package httpapi

import (
	"context"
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

type cmdbMockStore struct {
	*iamMockStore
	configs     map[string]*store.TenantCMDBConfig
	assets      []store.AssetRegistryEntry
	metadata    map[string]*store.AssetMetadata
	upsertCount int
}

func newCMDBMockStore() *cmdbMockStore {
	return &cmdbMockStore{
		iamMockStore: newIAMMockStore(),
		configs:      map[string]*store.TenantCMDBConfig{},
		metadata:     map[string]*store.AssetMetadata{},
	}
}

func cloneCMDBConfig(c *store.TenantCMDBConfig) *store.TenantCMDBConfig {
	if c == nil {
		return nil
	}
	copied := *c
	if c.LastSyncedAt != nil {
		t := *c.LastSyncedAt
		copied.LastSyncedAt = &t
	}
	return &copied
}

func (m *cmdbMockStore) GetTenantCMDBConfig(_ context.Context, tenantID string) (*store.TenantCMDBConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return cloneCMDBConfig(cfg), nil
}

func (m *cmdbMockStore) UpsertTenantCMDBConfig(_ context.Context, c *store.TenantCMDBConfig) (*store.TenantCMDBConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	updated := *c
	updated.UpdatedAt = time.Now().UTC()
	if existing, ok := m.configs[c.TenantID]; ok {
		updated.LastSyncedAt = existing.LastSyncedAt
		updated.LastSyncStatus = existing.LastSyncStatus
		updated.LastSyncError = existing.LastSyncError
		updated.LastMatched = existing.LastMatched
		updated.LastUpdated = existing.LastUpdated
		updated.LastUnmatched = existing.LastUnmatched
		updated.LastSkipped = existing.LastSkipped
	}
	m.configs[c.TenantID] = cloneCMDBConfig(&updated)
	return cloneCMDBConfig(&updated), nil
}

func (m *cmdbMockStore) DeleteTenantCMDBConfig(_ context.Context, tenantID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.configs[tenantID]; !ok {
		return false, nil
	}
	delete(m.configs, tenantID)
	return true, nil
}

func (m *cmdbMockStore) RecordTenantCMDBSync(_ context.Context, tenantID, status, errMsg string, matched, updated, unmatched, skipped int, syncedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil
	}
	cfg.LastSyncedAt = &syncedAt
	cfg.LastSyncStatus = status
	cfg.LastSyncError = errMsg
	cfg.LastMatched = matched
	cfg.LastUpdated = updated
	cfg.LastUnmatched = unmatched
	cfg.LastSkipped = skipped
	return nil
}

func (m *cmdbMockStore) ListRegistryAssetsForTenant(_ context.Context, tenantID string) ([]store.AssetRegistryEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.AssetRegistryEntry, 0, len(m.assets))
	for _, asset := range m.assets {
		if tenantID == "tenant-a" {
			out = append(out, asset)
		}
	}
	return out, nil
}

func (m *cmdbMockStore) GetAssetMetadata(_ context.Context, hostUUID string) (*store.AssetMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.metadata[hostUUID]; ok {
		copied := *existing
		copied.Tags = append([]string{}, existing.Tags...)
		return &copied, nil
	}
	def := store.DefaultAssetMetadata(hostUUID)
	for _, asset := range m.assets {
		if asset.HostUUID == hostUUID {
			def.Hostname = asset.Hostname
			break
		}
	}
	return def, nil
}

func (m *cmdbMockStore) UpsertAssetMetadata(_ context.Context, metadata *store.AssetMetadata, updatedBy string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := *metadata
	copied.Tags = append([]string{}, metadata.Tags...)
	copied.UpdatedBy = updatedBy
	copied.UpdatedAt = time.Now().UTC()
	metadata.UpdatedAt = copied.UpdatedAt
	metadata.UpdatedBy = updatedBy
	m.metadata[copied.HostUUID] = &copied
	m.upsertCount++
	return nil
}

func TestAdminCMDBConfigSyncAndErrors(t *testing.T) {
	st := newCMDBMockStore()
	st.assets = []store.AssetRegistryEntry{
		{HostUUID: "uuid-web-01", Hostname: "web-01"},
		{HostUUID: "uuid-db-01", Hostname: "db-01"},
		{HostUUID: "host-02", Hostname: "host-02-name"},
	}
	st.metadata["uuid-web-01"] = &store.AssetMetadata{
		HostUUID: "uuid-web-01", Hostname: "web-01", Owner: "Old Owner", BusinessService: "OldSvc",
		Criticality: "low", Tags: []string{"legacy"}, LifecycleStatus: "active",
	}
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("cmdb-test-signing-key-0123456789")},
	}
	password := strings.Join([]string{"cmdb", "password", "123"}, "-")

	// Unconfigured tenant behavior.
	w := httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodGet, "/api/admin/cmdb", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("initial CMDB GET = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminCMDBSync(w, iamCtxRequest(http.MethodPost, "/api/admin/cmdb/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("unconfigured CMDB sync = %d %s", w.Code, w.Body.String())
	}

	// Validation matrix.
	for _, bad := range []string{
		`not-json`,
		`{"provider":"zabbix","base_url":"https://cmdb.example","username":"u","password":"p"}`,
		`{"provider":"servicenow","base_url":"ftp://cmdb.example","username":"u","password":"p"}`,
		`{"provider":"servicenow","base_url":"http://cmdb.example","username":"u","password":"p"}`,
		`{"provider":"servicenow","base_url":"https://cmdb.example?x=1","username":"u","password":"p"}`,
		`{"provider":"servicenow","base_url":"https://cmdb.example","resource":"cmdb/ci","username":"u","password":"p"}`,
		`{"provider":"servicenow","base_url":"https://cmdb.example","resource":"cmdb-ci","username":"u","password":"p"}`,
		`{"provider":"device42","base_url":"https://cmdb.example","resource":"api/1.0/devices/","username":"u","password":"p"}`,
		`{"provider":"device42","base_url":"https://cmdb.example","resource":"/api/../devices","username":"u","password":"p"}`,
		`{"provider":"device42","base_url":"https://cmdb.example","query":"x=1","username":"u","password":"p"}`,
		`{"provider":"servicenow","base_url":"https://cmdb.example","username":"","password":"p"}`,
		`{"provider":"servicenow","base_url":"https://cmdb.example","username":"u"}`,
		`{"provider":"servicenow","base_url":"https://cmdb.example","username":"u","password":"bad\npass"}`,
		`{"provider":"servicenow","base_url":"https://cmdb.example","username":"u","password":"p","field_mapping":{"bogus":"name"}}`,
		`{"provider":"servicenow","base_url":"https://cmdb.example","username":"u","password":"p","field_mapping":{"hostname":"bad path!"}}`,
	} {
		w = httptest.NewRecorder()
		api.adminCMDB(w, iamCtxRequest(http.MethodPut, "/api/admin/cmdb", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad CMDB config %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// ServiceNow mock with reference objects and tag lists.
	var gotSNPath, gotSNQuery, gotSNAuth, gotSNLimit, gotSNDisplay string
	sn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSNPath = r.URL.Path
		gotSNQuery = r.URL.Query().Get("sysparm_query")
		gotSNLimit = r.URL.Query().Get("sysparm_limit")
		gotSNDisplay = r.URL.Query().Get("sysparm_display_value")
		gotSNAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": []map[string]any{
				{
					"name":             "WEB-01",
					"assigned_to":      map[string]any{"display_value": "Alice", "value": "user-1"},
					"business_service": map[string]any{"display_value": "Payments", "value": "svc-1"},
					"u_criticality":    "1 - Critical",
					"u_tags":           "prod,customer-facing",
				},
				{
					"name": "HOST-02", "assigned_to": "Bob", "business_service": "Platform",
					"u_criticality": "3 - Medium", "u_tags": []any{"prod", "blue"},
				},
				{"name": "unmatched-host", "assigned_to": "Nobody"},
				{"name": "", "assigned_to": "NoName"},
			},
		})
	}))
	defer sn.Close()
	api.cmdbClient = sn.Client()

	putBody := fmt.Sprintf(`{"provider":"servicenow","base_url":"%s","query":"install_status=1","username":"svc-janus","password":"%s"}`, sn.URL, password)
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodPut, "/api/admin/cmdb", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save ServiceNow config = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"configured":true`) || !strings.Contains(w.Body.String(), `"password_configured":true`) ||
		!strings.Contains(w.Body.String(), `"resource":"cmdb_ci"`) || !strings.Contains(w.Body.String(), `"tags":"u_tags"`) {
		t.Fatalf("saved ServiceNow view = %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), password) || strings.Contains(w.Body.String(), "password_ciphertext") {
		t.Fatalf("CMDB config response leaked password material: %s", w.Body.String())
	}
	savedCfg := st.configs["tenant-a"]
	if savedCfg == nil || !strings.HasPrefix(savedCfg.PasswordCiphertext, "v1:") || savedCfg.PasswordCiphertext == password {
		t.Fatalf("stored CMDB config = %+v", savedCfg)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "CMDB_CONFIG_UPDATE" || !strings.Contains(lastAudit.Details, "password_configured=true") || strings.Contains(lastAudit.Details, password) {
		t.Fatalf("CMDB config audit = %+v", lastAudit)
	}
	// Blank password preserves the encrypted secret.
	oldCipher := savedCfg.PasswordCiphertext
	preserveBody := fmt.Sprintf(`{"provider":"servicenow","base_url":"%s","query":"install_status=1","username":"svc-janus","password":""}`, sn.URL)
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodPut, "/api/admin/cmdb", preserveBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].PasswordCiphertext != oldCipher {
		t.Fatalf("preserve password PUT = %d %s cipher=%q", w.Code, w.Body.String(), st.configs["tenant-a"].PasswordCiphertext)
	}

	w = httptest.NewRecorder()
	api.adminCMDBSync(w, iamCtxRequest(http.MethodPost, "/api/admin/cmdb/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("ServiceNow sync = %d %s", w.Code, w.Body.String())
	}
	if gotSNPath != "/api/now/table/cmdb_ci" || gotSNQuery != "install_status=1" || gotSNLimit != "1000" || gotSNDisplay != "all" ||
		!strings.HasPrefix(gotSNAuth, "Basic ") {
		t.Fatalf("ServiceNow request path=%q query=%q limit=%q display=%q auth=%q", gotSNPath, gotSNQuery, gotSNLimit, gotSNDisplay, gotSNAuth)
	}
	var syncResp struct {
		Status    string `json:"status"`
		Provider  string `json:"provider"`
		Matched   int    `json:"matched"`
		Updated   int    `json:"updated"`
		Unmatched int    `json:"unmatched"`
		Skipped   int    `json:"skipped"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Status != "synced" || syncResp.Provider != "servicenow" || syncResp.Matched != 2 || syncResp.Updated != 2 ||
		syncResp.Unmatched != 1 || syncResp.Skipped != 1 {
		t.Fatalf("ServiceNow sync response = %+v", syncResp)
	}
	web := st.metadata["uuid-web-01"]
	if web.Owner != "Alice" || web.BusinessService != "Payments" || web.Criticality != "critical" ||
		strings.Join(web.Tags, ",") != "customer-facing,legacy,prod" || web.UpdatedBy != "cmdb:servicenow" {
		t.Fatalf("synced web-01 metadata = %+v", web)
	}
	host02 := st.metadata["host-02"]
	if host02.Owner != "Bob" || host02.BusinessService != "Platform" || host02.Criticality != "medium" ||
		strings.Join(host02.Tags, ",") != "blue,prod" || host02.LifecycleStatus != "active" {
		t.Fatalf("synced host-02 metadata = %+v", host02)
	}
	cfgNow := st.configs["tenant-a"]
	if cfgNow.LastSyncStatus != "synced" || cfgNow.LastMatched != 2 || cfgNow.LastUpdated != 2 ||
		cfgNow.LastUnmatched != 1 || cfgNow.LastSkipped != 1 || cfgNow.LastSyncedAt == nil {
		t.Fatalf("sync metadata = %+v", cfgNow)
	}
	auditJoins := strings.Join(st.auditActions(), ",")
	if !strings.Contains(auditJoins, "CMDB_SYNC") || !strings.Contains(auditJoins, "CMDB_ASSET_UPDATE") {
		t.Fatalf("sync audits = %s", auditJoins)
	}

	// Repeating the sync applies no duplicate metadata updates.
	upsertsBefore := st.upsertCount
	w = httptest.NewRecorder()
	api.adminCMDBSync(w, iamCtxRequest(http.MethodPost, "/api/admin/cmdb/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"updated":0`) || st.upsertCount != upsertsBefore {
		t.Fatalf("idempotent sync = %d %s upserts=%d->%d", w.Code, w.Body.String(), upsertsBefore, st.upsertCount)
	}

	// Upstream HTTP error and invalid payload record failure status.
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	defer failing.Close()
	api.cmdbClient = failing.Client()
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodPut, "/api/admin/cmdb",
		fmt.Sprintf(`{"provider":"servicenow","base_url":"%s","username":"svc-janus","password":""}`, failing.URL),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("update failing base url = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminCMDBSync(w, iamCtxRequest(http.MethodPost, "/api/admin/cmdb/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "HTTP 500") {
		t.Fatalf("upstream error sync = %d %s", w.Code, w.Body.String())
	}
	if cfgNow = st.configs["tenant-a"]; cfgNow.LastSyncStatus != "error" || !strings.Contains(cfgNow.LastSyncError, "HTTP 500") || cfgNow.LastUpdated != 0 {
		t.Fatalf("failed sync metadata = %+v", cfgNow)
	}
	lastAudit = st.audit[len(st.audit)-1]
	if lastAudit.Action != "CMDB_SYNC" || !strings.Contains(lastAudit.Details, "success=false") || !strings.Contains(lastAudit.Details, "HTTP 500") {
		t.Fatalf("failed sync audit = %+v", lastAudit)
	}
	badJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`not-json`))
	}))
	defer badJSON.Close()
	api.cmdbClient = badJSON.Client()
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodPut, "/api/admin/cmdb",
		fmt.Sprintf(`{"provider":"servicenow","base_url":"%s","username":"svc-janus","password":""}`, badJSON.URL),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("set bad json base = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminCMDBSync(w, iamCtxRequest(http.MethodPost, "/api/admin/cmdb/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "invalid ServiceNow table response") {
		t.Fatalf("invalid JSON sync = %d %s", w.Code, w.Body.String())
	}

	// Device42 sync uses configurable resource path, limit param and default mapping.
	var gotD42Path, gotD42Limit, gotD42Auth string
	d42 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotD42Path = r.URL.Path
		gotD42Limit = r.URL.Query().Get("limit")
		gotD42Auth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"devices": []map[string]any{
				{"name": "db-01", "owner": "Bob", "service": "Database", "criticality": "High", "tags": []any{"db", "prod"}},
			},
		})
	}))
	defer d42.Close()
	api.cmdbClient = d42.Client()
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodPut, "/api/admin/cmdb",
		fmt.Sprintf(`{"provider":"device42","base_url":"%s","resource":"/api/1.0/devices/","username":"svc-janus","password":""}`, d42.URL),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"business_service":"service"`) || !strings.Contains(w.Body.String(), `"password_configured":true`) {
		t.Fatalf("save Device42 config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminCMDBSync(w, iamCtxRequest(http.MethodPost, "/api/admin/cmdb/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"updated":1`) {
		t.Fatalf("Device42 sync = %d %s", w.Code, w.Body.String())
	}
	if gotD42Path != "/api/1.0/devices/" || gotD42Limit != "1000" || !strings.HasPrefix(gotD42Auth, "Basic ") {
		t.Fatalf("Device42 request path=%q limit=%q auth=%q", gotD42Path, gotD42Limit, gotD42Auth)
	}
	db := st.metadata["uuid-db-01"]
	if db.Owner != "Bob" || db.BusinessService != "Database" || db.Criticality != "high" ||
		strings.Join(db.Tags, ",") != "db,prod" || db.UpdatedBy != "cmdb:device42" {
		t.Fatalf("synced db-01 metadata = %+v", db)
	}

	// Tenant isolation.
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodGet, "/api/admin/cmdb", "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("tenant-b CMDB config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminCMDBSync(w, iamCtxRequest(http.MethodPost, "/api/admin/cmdb/sync", "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("tenant-b CMDB sync = %d %s", w.Code, w.Body.String())
	}
	// Secret clearing and config delete.
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodPut, "/api/admin/cmdb",
		fmt.Sprintf(`{"provider":"device42","base_url":"%s","resource":"/api/1.0/devices/","username":"svc-janus","clear_password":true}`, d42.URL),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].PasswordCiphertext != "" || !strings.Contains(w.Body.String(), `"password_configured":false`) {
		t.Fatalf("clear CMDB password = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodDelete, "/api/admin/cmdb", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete CMDB config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodDelete, "/api/admin/cmdb", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second delete CMDB config = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminCMDB(w, iamCtxRequest(http.MethodPost, "/api/admin/cmdb", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST CMDB config = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminCMDBSync(w, iamCtxRequest(http.MethodGet, "/api/admin/cmdb/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET CMDB sync = %d", w.Code)
	}
}
