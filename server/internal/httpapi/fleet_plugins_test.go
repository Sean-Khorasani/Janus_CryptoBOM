package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type pluginRegistryMockStore struct {
	store.Store
	entries map[string]map[string]store.PluginRegistryEntry
	audits  []store.AuditLog
	seq     int
}

func newPluginRegistryMockStore() *pluginRegistryMockStore {
	return &pluginRegistryMockStore{entries: map[string]map[string]store.PluginRegistryEntry{}}
}

func (m *pluginRegistryMockStore) ListPluginRegistryForTenant(_ context.Context, tenantID string) ([]store.PluginRegistryEntry, error) {
	out := []store.PluginRegistryEntry{}
	for _, e := range m.entries[tenantID] {
		out = append(out, e)
	}
	return out, nil
}

func (m *pluginRegistryMockStore) GetPluginRegistryEntryForTenant(_ context.Context, tenantID, pluginID string) (*store.PluginRegistryEntry, error) {
	if e, ok := m.entries[tenantID][pluginID]; ok {
		cp := e
		return &cp, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *pluginRegistryMockStore) UpsertPluginRegistryEntryForTenant(_ context.Context, tenantID string, e *store.PluginRegistryEntry) error {
	if m.entries[tenantID] == nil {
		m.entries[tenantID] = map[string]store.PluginRegistryEntry{}
	}
	now := time.Now().UTC()
	if e.PluginID == "" {
		m.seq++
		e.PluginID = fmt.Sprintf("plugin-%d", m.seq)
	}
	if existing, ok := m.entries[tenantID][e.PluginID]; ok {
		e.CreatedAt = existing.CreatedAt
		e.CreatedBy = existing.CreatedBy
	} else {
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	e.TenantID = tenantID
	m.entries[tenantID][e.PluginID] = *e
	return nil
}

func (m *pluginRegistryMockStore) DeletePluginRegistryEntryForTenant(_ context.Context, tenantID, pluginID string) (bool, error) {
	if _, ok := m.entries[tenantID][pluginID]; !ok {
		return false, nil
	}
	delete(m.entries[tenantID], pluginID)
	return true, nil
}

func (m *pluginRegistryMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestFleetPluginRegistryCRUDHealthManifestAndGates(t *testing.T) {
	st := newPluginRegistryMockStore()
	key := []byte("plugin-signing-key-0123456789abcdef")
	api := &API{store: st, cfg: config.Config{CommandSigningKey: key}}
	serve := func(method, path, body, user, role, tenant string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := iamCtxRequest(method, path, body, user, role, tenant)
		if strings.HasPrefix(path, "/api/fleet/plugins/") {
			api.fleetPluginByID(rec, req)
		} else {
			api.fleetPlugins(rec, req)
		}
		return rec
	}

	// Gates and empty list.
	rec := serve(http.MethodGet, "/api/fleet/plugins", "", "viewer-a", "viewer", "tenant-a")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" || rec.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("empty list = %d %s headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	if rec := serve(http.MethodPost, "/api/fleet/plugins", `{}`, "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST = %d", rec.Code)
	}
	if rec := serve(http.MethodDelete, "/api/fleet/plugins?id=plugin-1", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE = %d", rec.Code)
	}
	if rec := serve(http.MethodPut, "/api/fleet/plugins", `{}`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT = %d", rec.Code)
	}
	if rec := serve(http.MethodPost, "/api/fleet/plugins", `{bad`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON = %d", rec.Code)
	}

	// Validation matrix.
	valid := func(over string) string {
		base := `{"name":"cng-probe","version":"1.2.0","command":"/usr/bin/certutil","args":["-csplist"]}`
		if over == "{}" {
			return "{"
		}
		return base[:len(base)-1] + "," + over + "}"
	}
	for _, tc := range []struct {
		name string
		body string
		msg  string
	}{
		{"bad name", `{"name":"bad name!","version":"1","command":"x"}`, "name must be"},
		{"long name", `{"name":"` + strings.Repeat("a", 65) + `","version":"1","command":"x"}`, "name must be"},
		{"bad version", `{"name":"p","version":"1/2","command":"x"}`, "version must be"},
		{"control description", `{"name":"p","version":"1","description":"bad\u0007","command":"x"}`, "description must be"},
		{"missing command", `{"name":"p","version":"1","command":"  "}`, "command is required"},
		{"control command", `{"name":"p","version":"1","command":"x\u0007"}`, "command is required"},
		{"too many args", `{"name":"p","version":"1","command":"x","args":[` + strings.Repeat(`"a",`, 33) + `"z"]}`, "at most 32"},
		{"control arg", `{"name":"p","version":"1","command":"x","args":["bad\u0007arg"]}`, "each arg"},
		{"bad timeout", valid(`"timeout_seconds":4000`), "timeout_seconds"},
		{"bad memory", valid(`"max_memory_mb":32`), "max_memory_mb"},
		{"bad cpu", valid(`"max_cpu_percent":101`), "max_cpu_percent"},
	} {
		rec := serve(http.MethodPost, "/api/fleet/plugins", tc.body, "op-a", "operator", "tenant-a")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.msg) {
			t.Fatalf("%s = %d %s, want 400 containing %q", tc.name, rec.Code, rec.Body.String(), tc.msg)
		}
	}
	if rec := serve(http.MethodPost, "/api/fleet/plugins", `{"plugin_id":"missing","name":"p","version":"1","command":"x"}`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown update = %d %s", rec.Code, rec.Body.String())
	}

	// Create with defaults.
	rec = serve(http.MethodPost, "/api/fleet/plugins", `{"name":"cng-probe","version":"1.2.0","description":" Windows CNG probe ","command":"/usr/bin/certutil","args":["-csplist"]}`, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("create plugin = %d %s", rec.Code, rec.Body.String())
	}
	var created store.PluginRegistryEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.PluginID != "plugin-1" || created.Name != "cng-probe" || created.Version != "1.2.0" ||
		created.Description != "Windows CNG probe" || created.Command != "/usr/bin/certutil" ||
		len(created.Args) != 1 || created.Args[0] != "-csplist" ||
		created.TimeoutSeconds != 30 || created.MaxMemoryMB != 512 || created.MaxCPUPercent != 50 ||
		!created.Enabled || created.CreatedBy != "op-a" || created.Health != "no_data" ||
		created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Fatalf("created plugin = %+v", created)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "PLUGIN_REGISTRY_SAVE" ||
		!strings.Contains(last.Details, "plugin_id=plugin-1 name=cng-probe version=1.2.0 enabled=true command=/usr/bin/certutil args=1 timeout=30 memory=512 cpu=50 tenant=tenant-a") {
		t.Fatalf("save audit = %+v", last)
	}

	// Duplicate name+version conflicts; updates replace fields and preserve enabled when omitted.
	if rec := serve(http.MethodPost, "/api/fleet/plugins", `{"name":"cng-probe","version":"1.2.0","command":"/bin/other"}`, "op-b", "operator", "tenant-a"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already exists") {
		t.Fatalf("duplicate plugin = %d %s", rec.Code, rec.Body.String())
	}
	rec = serve(http.MethodPost, "/api/fleet/plugins", `{"plugin_id":"plugin-1","name":"cng-probe","version":"1.2.1","command":"/usr/bin/certutil","args":["-a","-b"],"timeout_seconds":45,"max_memory_mb":1024,"max_cpu_percent":75,"enabled":false}`, "op-b", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("update plugin = %d %s", rec.Code, rec.Body.String())
	}
	var updated store.PluginRegistryEntry
	_ = json.Unmarshal(rec.Body.Bytes(), &updated)
	if updated.PluginID != "plugin-1" || updated.Version != "1.2.1" || updated.Enabled ||
		updated.TimeoutSeconds != 45 || updated.MaxMemoryMB != 1024 || updated.MaxCPUPercent != 75 ||
		!updated.CreatedAt.Equal(created.CreatedAt) || updated.CreatedBy != "op-a" || updated.Health != "disabled" {
		t.Fatalf("updated plugin = %+v", updated)
	}
	rec = serve(http.MethodPost, "/api/fleet/plugins", `{"plugin_id":"plugin-1","name":"cng-probe","version":"1.2.1","command":"/usr/bin/certutil"}`, "op-b", "operator", "tenant-a")
	var preserved store.PluginRegistryEntry
	_ = json.Unmarshal(rec.Body.Bytes(), &preserved)
	if rec.Code != http.StatusOK || preserved.Enabled {
		t.Fatalf("enabled not preserved on update = %d %+v", rec.Code, preserved)
	}

	// Re-enable and set usage states to exercise health statuses.
	st.entries["tenant-a"]["plugin-1"] = store.PluginRegistryEntry{
		PluginID: "plugin-1", TenantID: "tenant-a", Name: "cng-probe", Version: "1.2.1",
		Command: "/usr/bin/certutil", TimeoutSeconds: 30, MaxMemoryMB: 512, MaxCPUPercent: 50,
		Enabled: true, AgentsReporting: 2, LastReportedAt: pluginTimePtr(time.Now().UTC()),
	}
	st.entries["tenant-a"]["plugin-2"] = store.PluginRegistryEntry{
		PluginID: "plugin-2", TenantID: "tenant-a", Name: "stale-plugin", Version: "1",
		Command: "/bin/stale", TimeoutSeconds: 30, MaxMemoryMB: 512, MaxCPUPercent: 50,
		Enabled: true, AgentsReporting: 1, LastReportedAt: pluginTimePtr(time.Now().UTC().Add(-40 * 24 * time.Hour)),
	}
	st.entries["tenant-a"]["plugin-3"] = store.PluginRegistryEntry{
		PluginID: "plugin-3", TenantID: "tenant-a", Name: "never-seen", Version: "1",
		Command: "/bin/never", TimeoutSeconds: 30, MaxMemoryMB: 512, MaxCPUPercent: 50, Enabled: true,
	}
	st.entries["tenant-b"] = map[string]store.PluginRegistryEntry{
		"plugin-9": {
			PluginID: "plugin-9", TenantID: "tenant-b", Name: "other", Version: "1", Command: "/bin/other",
			TimeoutSeconds: 30, MaxMemoryMB: 512, MaxCPUPercent: 50, Enabled: true,
		},
	}
	rec = serve(http.MethodGet, "/api/fleet/plugins", "", "viewer-a", "viewer", "tenant-a")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "3" || strings.Contains(rec.Body.String(), "plugin-9") {
		t.Fatalf("list = %d %s headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	var listed []store.PluginRegistryEntry
	_ = json.Unmarshal(rec.Body.Bytes(), &listed)
	healthByID := map[string]string{}
	for _, e := range listed {
		healthByID[e.PluginID] = e.Health
	}
	if healthByID["plugin-1"] != "healthy" || healthByID["plugin-2"] != "stale" || healthByID["plugin-3"] != "no_data" {
		t.Fatalf("health statuses = %+v", healthByID)
	}

	// Signed manifest: deterministic TOML, SHA-256 and HMAC signature.
	rec = serve(http.MethodGet, "/api/fleet/plugins/plugin-1/manifest", "", "viewer-a", "viewer", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("manifest = %d %s", rec.Code, rec.Body.String())
	}
	var manifest pluginManifestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	wantTOML := "name = \"cng-probe\"\ncommand = \"/usr/bin/certutil\"\nargs = []\ntimeout_seconds = 30\nmax_memory_mb = 512\nmax_cpu_percent = 50\n"
	if manifest.PluginID != "plugin-1" || manifest.Name != "cng-probe" || manifest.Version != "1.2.1" || !manifest.Enabled ||
		manifest.ManifestTOML != wantTOML || manifest.SignatureAlgorithm != "hmac-sha256" || manifest.KeySource != "command_signing_key" || manifest.SignedAt.IsZero() {
		t.Fatalf("manifest response = %+v", manifest)
	}
	sum := sha256.Sum256([]byte(wantTOML))
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(wantTOML))
	if manifest.SHA256 != hex.EncodeToString(sum[:]) || manifest.Signature != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("manifest digest/signature mismatch: %+v", manifest)
	}
	if rec := serve(http.MethodGet, "/api/fleet/plugins/plugin-9/manifest", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant manifest = %d", rec.Code)
	}
	if rec := serve(http.MethodGet, "/api/fleet/plugins/plugin-1/other", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("bad manifest route = %d", rec.Code)
	}
	if rec := serve(http.MethodPost, "/api/fleet/plugins/plugin-1/manifest", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST manifest = %d", rec.Code)
	}
	noKeyAPI := &API{store: st}
	rec = httptest.NewRecorder()
	noKeyAPI.fleetPluginByID(rec, iamCtxRequest(http.MethodGet, "/api/fleet/plugins/plugin-1/manifest", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "signing key") {
		t.Fatalf("unsigned manifest = %d %s", rec.Code, rec.Body.String())
	}

	// Delete validation, tenant isolation and audit.
	if rec := serve(http.MethodDelete, "/api/fleet/plugins", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("delete missing id = %d", rec.Code)
	}
	if rec := serve(http.MethodDelete, "/api/fleet/plugins?id=plugin-9", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d", rec.Code)
	}
	rec = serve(http.MethodDelete, "/api/fleet/plugins?id=plugin-3", "", "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted":true`) {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "PLUGIN_REGISTRY_DELETE" ||
		!strings.Contains(last.Details, "plugin_id=plugin-3 tenant=tenant-a") {
		t.Fatalf("delete audit = %+v", last)
	}
	if rec := serve(http.MethodDelete, "/api/fleet/plugins?id=plugin-3", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("second delete = %d", rec.Code)
	}
}

func pluginTimePtr(t time.Time) *time.Time { return &t }

func TestAgentRemoteConfigPushesSignedPlugins(t *testing.T) {
	key := []byte("agent-plugin-signing-key-0123456789")
	st := &agentEndpointsMockStore{
		handlerMockStore: handlerMockStore{hostTenants: map[string]string{"host-1": "tenant-a", "host-2": "tenant-b"}},
		pluginRegistry: map[string][]store.PluginRegistryEntry{
			"tenant-a": {
				{PluginID: "p1", TenantID: "tenant-a", Name: "cng-probe", Version: "1.2.0",
					Description: "Windows probe", Command: "/usr/bin/certutil", Args: []string{"-csplist", "-v"},
					TimeoutSeconds: 45, MaxMemoryMB: 1024, MaxCPUPercent: 75, Enabled: true},
				{PluginID: "p2", TenantID: "tenant-a", Name: "disabled-plugin", Version: "1",
					Command: "/bin/disabled", Enabled: false},
			},
			"tenant-b": {
				{PluginID: "p3", TenantID: "tenant-b", Name: "other-plugin", Version: "2.0.0",
					Command: "/bin/other", TimeoutSeconds: 30, MaxMemoryMB: 512, MaxCPUPercent: 50, Enabled: true},
			},
		},
	}
	api := &API{store: st, cfg: config.Config{CommandSigningKey: key}}
	fetch := func(host string) store.AgentScanConfig {
		t.Helper()
		rec := httptest.NewRecorder()
		api.agentRemoteConfig(rec, httptest.NewRequest(http.MethodGet, "/api/agent/config?host_uuid="+host, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("agent config %s = %d %s", host, rec.Code, rec.Body.String())
		}
		var cfg store.AgentScanConfig
		if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfg := fetch("host-1")
	if !strings.HasPrefix(cfg.PluginRegistryVersion, "plugins-") || len(cfg.PluginRegistryVersion) != len("plugins-")+16 ||
		len(cfg.Plugins) != 1 {
		t.Fatalf("tenant-a plugin config = version=%q plugins=%+v", cfg.PluginRegistryVersion, cfg.Plugins)
	}
	remote := cfg.Plugins[0]
	wantTOML := "name = \"cng-probe\"\ncommand = \"/usr/bin/certutil\"\nargs = [\"-csplist\", \"-v\"]\ntimeout_seconds = 45\nmax_memory_mb = 1024\nmax_cpu_percent = 75\n"
	if remote.Name != "cng-probe" || remote.Version != "1.2.0" || remote.ManifestTOML != wantTOML {
		t.Fatalf("remote plugin = %+v", remote)
	}
	sum := sha256.Sum256([]byte(wantTOML))
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(wantTOML))
	if remote.SHA256 != hex.EncodeToString(sum[:]) || remote.Signature != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("remote plugin digest/signature mismatch: %+v", remote)
	}
	other := fetch("host-2")
	if other.PluginRegistryVersion == cfg.PluginRegistryVersion || len(other.Plugins) != 1 ||
		other.Plugins[0].Name != "other-plugin" || other.Plugins[0].Version != "2.0.0" {
		t.Fatalf("tenant-b plugin config = %+v", other)
	}
	// Without a configured signing key remote plugins are omitted.
	noKey := &API{store: st}
	rec := httptest.NewRecorder()
	noKey.agentRemoteConfig(rec, httptest.NewRequest(http.MethodGet, "/api/agent/config?host_uuid=host-1", nil))
	var unsigned store.AgentScanConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &unsigned); err != nil {
		t.Fatal(err)
	}
	if unsigned.PluginRegistryVersion != "" || len(unsigned.Plugins) != 0 {
		t.Fatalf("unsigned plugin push = %+v", unsigned)
	}
}
