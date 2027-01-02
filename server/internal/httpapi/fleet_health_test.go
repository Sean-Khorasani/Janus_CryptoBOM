package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/version"
)

type fleetHealthMockStore struct {
	store.Store
	snapshots   []store.AgentHealthSnapshot
	assets      map[string]*store.Asset
	tenants     map[string]string
	quarantines map[string]bool
	scanConfig  *store.AgentScanConfig
	diagnostics string
	audits      []store.AuditLog
}

func newFleetHealthMockStore() *fleetHealthMockStore {
	return &fleetHealthMockStore{
		assets: map[string]*store.Asset{
			"host-a": {HostUUID: "host-a", Hostname: "agent-a", OSName: "Linux", OSVersion: "24.04", AgentVersion: version.Version, LastSeen: time.Now().UTC()},
			"host-b": {HostUUID: "host-b", Hostname: "agent-b", OSName: "Linux", OSVersion: "24.04", AgentVersion: version.Version, LastSeen: time.Now().UTC()},
		},
		tenants:     map[string]string{"host-a": "tenant-a", "host-b": "tenant-b"},
		quarantines: map[string]bool{},
		scanConfig:  &store.AgentScanConfig{HostUUID: "host-a", Configured: true, ScanRoots: []string{"/srv/app"}, ScanIntervalSeconds: 900},
	}
}

func (m *fleetHealthMockStore) ListAgentHealthForTenant(_ context.Context, _ string, _ time.Time) ([]store.AgentHealthSnapshot, error) {
	return append([]store.AgentHealthSnapshot(nil), m.snapshots...), nil
}

func (m *fleetHealthMockStore) QuarantineAgent(_ context.Context, tenantID, hostUUID, reason, actor string, now time.Time) error {
	if m.tenants[hostUUID] != tenantID {
		return pgx.ErrNoRows
	}
	m.quarantines[hostUUID] = true
	for i := range m.snapshots {
		if m.snapshots[i].HostUUID == hostUUID {
			m.snapshots[i].Quarantined = true
			m.snapshots[i].QuarantineReason = reason
			m.snapshots[i].QuarantinedBy = actor
			m.snapshots[i].QuarantinedAt = &now
		}
	}
	return nil
}

func (m *fleetHealthMockStore) ReleaseAgentQuarantine(_ context.Context, tenantID, hostUUID, _ string, _ time.Time) (bool, error) {
	if m.tenants[hostUUID] != tenantID || !m.quarantines[hostUUID] {
		return false, nil
	}
	delete(m.quarantines, hostUUID)
	for i := range m.snapshots {
		if m.snapshots[i].HostUUID == hostUUID {
			m.snapshots[i].Quarantined = false
			m.snapshots[i].QuarantineReason = ""
			m.snapshots[i].QuarantinedBy = ""
			m.snapshots[i].QuarantinedAt = nil
		}
	}
	return true, nil
}

func (m *fleetHealthMockStore) AgentByID(_ context.Context, hostUUID string) (*store.Asset, error) {
	if a, ok := m.assets[hostUUID]; ok {
		cp := *a
		return &cp, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *fleetHealthMockStore) AssetTenant(_ context.Context, hostUUID string) (string, error) {
	if t, ok := m.tenants[hostUUID]; ok {
		return t, nil
	}
	return "", pgx.ErrNoRows
}

func (m *fleetHealthMockStore) GetAgentScanConfig(_ context.Context, hostUUID string) (*store.AgentScanConfig, error) {
	cp := *m.scanConfig
	cp.HostUUID = hostUUID
	return &cp, nil
}

func (m *fleetHealthMockStore) GetAgentDiagnostics(_ context.Context, _ string) (string, error) {
	return m.diagnostics, nil
}

func (m *fleetHealthMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestFleetHealthAlertsSummaryAndRules(t *testing.T) {
	st := newFleetHealthMockStore()
	now := time.Now().UTC()
	old := now.Add(-2 * time.Hour)
	quarantinedAt := now.Add(-10 * time.Minute)
	st.snapshots = []store.AgentHealthSnapshot{
		{HostUUID: "a-good", Hostname: "good", AgentVersion: version.Version, LastSeen: now, LifecycleStatus: "active"},
		{
			HostUUID: "a-bad", Hostname: "bad", AgentVersion: "0.9.0", LastSeen: old, Stalled: true,
			LifecycleStatus: "active", CommandTotal: 4, CommandFailed: 3,
		},
		{
			HostUUID: "a-quarantine", Hostname: "q1", AgentVersion: version.Version, LastSeen: now,
			LifecycleStatus: "active", Quarantined: true, QuarantineReason: "compromised",
			QuarantinedBy: "op-a", QuarantinedAt: &quarantinedAt, CommandTotal: 2, CommandFailed: 1,
		},
		{HostUUID: "a-lifecycle", Hostname: "q2", AgentVersion: version.Version, LastSeen: now, LifecycleStatus: "quarantined"},
	}
	api := &API{store: st}
	rec := httptest.NewRecorder()
	api.fleetHealth(rec, iamCtxRequest(http.MethodGet, "/api/fleet/health", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET health = %d %s", rec.Code, rec.Body.String())
	}
	var resp fleetHealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.TenantID != "tenant-a" || resp.RecommendedVersion != version.Version || len(resp.Agents) != 4 || resp.GeneratedAt.IsZero() {
		t.Fatalf("health response = %+v", resp)
	}
	if resp.Summary.Total != 4 || resp.Summary.Healthy != 1 || resp.Summary.Stalled != 1 ||
		resp.Summary.Quarantined != 2 || resp.Summary.VersionDrift != 1 || resp.Summary.CommandFailures != 1 ||
		resp.Summary.Alerts != 5 {
		t.Fatalf("summary = %+v", resp.Summary)
	}
	byID := map[string]fleetAgentHealth{}
	for _, a := range resp.Agents {
		byID[a.HostUUID] = a
	}
	if good := byID["a-good"]; !good.Healthy || len(good.Alerts) != 0 {
		t.Fatalf("good agent = %+v", good)
	}
	bad := byID["a-bad"]
	if bad.Healthy || len(bad.Alerts) != 3 {
		t.Fatalf("bad agent = %+v", bad)
	}
	rules := map[string]fleetHealthAlert{}
	for _, al := range bad.Alerts {
		rules[al.Rule] = al
	}
	if rules["agent_stalled"].Severity != "high" || rules["agent_version_drift"].Severity != "medium" ||
		rules["agent_command_failures"].Severity != "high" ||
		!strings.Contains(rules["agent_command_failures"].Message, "3 of 4") ||
		rules["agent_version_drift"].Details["agent_version"] != "0.9.0" {
		t.Fatalf("bad alerts = %+v", bad.Alerts)
	}
	q1 := byID["a-quarantine"]
	if !q1.Quarantined || len(q1.Alerts) != 1 || q1.Alerts[0].Rule != "agent_quarantined" ||
		!strings.Contains(q1.Alerts[0].Message, "compromised") || q1.QuarantineReason != "compromised" ||
		q1.QuarantinedBy != "op-a" || q1.QuarantinedAt == nil {
		t.Fatalf("q1 agent = %+v", q1)
	}
	// One failed command out of two does not trip the command-failure rule.
	if q2 := byID["a-lifecycle"]; !q2.Quarantined || len(q2.Alerts) != 1 || q2.Alerts[0].Rule != "agent_quarantined" {
		t.Fatalf("lifecycle quarantined agent = %+v", q2)
	}
	rec = httptest.NewRecorder()
	api.fleetHealth(rec, iamCtxRequest(http.MethodPost, "/api/fleet/health", "{}", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST health = %d", rec.Code)
	}
}

func TestAgentQuarantineReleaseBundleAndRedaction(t *testing.T) {
	st := newFleetHealthMockStore()
	now := time.Now().UTC()
	st.snapshots = []store.AgentHealthSnapshot{
		{HostUUID: "host-a", Hostname: "agent-a", AgentVersion: version.Version, LastSeen: now, LifecycleStatus: "active", CommandTotal: 2, CommandFailed: 1},
	}
	tokenA := "super" + "secret" + "token123"
	skA := "sk-" + "1234567890" + "abcdefghij"
	passwordVal := "hunt" + "er2"
	urlCred := "us" + "er:pa" + "ss"
	pemBody := "MIIE" + "ow"
	skB := "sk-" + "abcdefghij" + "klmnopqrstuvwx"
	apiKeyName := "api" + "_key"
	st.diagnostics = "boot ok\nAuthorization: Bearer " + tokenA + "\n" + apiKeyName + "=" + skA +
		"\ndb password=" + passwordVal + "\nhttps://" + urlCred + "@example.com/path\n" +
		"-----BEGIN RSA PRIVATE KEY-----\n" + pemBody + "\n-----END RSA PRIVATE KEY-----\n" + skB
	api := &API{store: st}
	callAgent := func(method, path, body, user, role, tenant string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.agentRoutes(rec, iamCtxRequest(method, path, body, user, role, tenant))
		return rec
	}

	// Quarantine gates and validation.
	if rec := callAgent(http.MethodGet, "/api/agents/host-a/quarantine", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET quarantine = %d", rec.Code)
	}
	if rec := callAgent(http.MethodPost, "/api/agents/host-a/quarantine", `{}`, "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer quarantine = %d", rec.Code)
	}
	if rec := callAgent(http.MethodPost, "/api/agents/host-a/quarantine", `{bad`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON quarantine = %d", rec.Code)
	}
	if rec := callAgent(http.MethodPost, "/api/agents/host-a/quarantine", `{"reason":"bad\u0007reason"}`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("control reason quarantine = %d", rec.Code)
	}
	if rec := callAgent(http.MethodPost, "/api/agents/host-a/quarantine", `{"reason":"`+strings.Repeat("x", 501)+`"}`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("long reason quarantine = %d", rec.Code)
	}
	if rec := callAgent(http.MethodPost, "/api/agents/missing/quarantine", `{}`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown quarantine = %d", rec.Code)
	}
	if rec := callAgent(http.MethodPost, "/api/agents/host-b/quarantine", `{}`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant quarantine = %d", rec.Code)
	}
	rec := callAgent(http.MethodPost, "/api/agents/host-a/quarantine", `{"reason":"suspicious scan output"}`, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"quarantined":true`) || !strings.Contains(rec.Body.String(), `"reason":"suspicious scan output"`) {
		t.Fatalf("quarantine = %d %s", rec.Code, rec.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "AGENT_QUARANTINE" || last.Username != "op-a" ||
		!strings.Contains(last.Details, "host_uuid=host-a reason=suspicious scan output tenant=tenant-a") {
		t.Fatalf("quarantine audit = %+v", last)
	}

	// Release gates and idempotency.
	if rec := callAgent(http.MethodPost, "/api/agents/host-a/quarantine/release", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer release = %d", rec.Code)
	}
	if rec := callAgent(http.MethodGet, "/api/agents/host-a/quarantine/release", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET release = %d", rec.Code)
	}
	rec = callAgent(http.MethodPost, "/api/agents/host-a/quarantine/release", "", "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"quarantined":false`) {
		t.Fatalf("release = %d %s", rec.Code, rec.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "AGENT_QUARANTINE_RELEASE" ||
		!strings.Contains(last.Details, "host_uuid=host-a tenant=tenant-a") {
		t.Fatalf("release audit = %+v", last)
	}
	if rec := callAgent(http.MethodPost, "/api/agents/host-a/quarantine/release", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("second release = %d", rec.Code)
	}
	if rec := callAgent(http.MethodPost, "/api/agents/missing/quarantine/release", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown release = %d", rec.Code)
	}

	// Diagnostic bundle requires operator/admin, is tenant-scoped and redacted.
	if rec := callAgent(http.MethodGet, "/api/agents/host-a/diagnostics/bundle", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer bundle = %d", rec.Code)
	}
	if rec := callAgent(http.MethodGet, "/api/agents/host-a/diagnostics/bundle", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusOK {
		t.Fatalf("bundle = %d %s", rec.Code, rec.Body.String())
	} else {
		var bundle agentDiagnosticsBundle
		if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
			t.Fatal(err)
		}
		if bundle.HostUUID != "host-a" || bundle.TenantID != "tenant-a" || bundle.ScanConfig == nil ||
			bundle.ScanConfig.ScanRoots[0] != "/srv/app" || bundle.DiagnosticsRedactions < 5 ||
			bundle.CommandTotal24h != 2 || bundle.CommandFailed24h != 1 || bundle.Quarantined {
			t.Fatalf("bundle = %+v", bundle)
		}
		for _, secret := range []string{tokenA, skA, passwordVal, urlCred, pemBody, skB} {
			if strings.Contains(bundle.Diagnostics, secret) {
				t.Fatalf("bundle leaked %q: %s", secret, bundle.Diagnostics)
			}
		}
		for _, want := range []string{"<redacted>", "<redacted-private-key>", "boot ok"} {
			if !strings.Contains(bundle.Diagnostics, want) {
				t.Fatalf("bundle missing %q: %s", want, bundle.Diagnostics)
			}
		}
		if last := st.audits[len(st.audits)-1]; last.Action != "AGENT_DIAGNOSTICS_BUNDLE" ||
			!strings.Contains(last.Details, "host_uuid=host-a redactions=") || !strings.Contains(last.Details, "tenant=tenant-a") {
			t.Fatalf("bundle audit = %+v", last)
		}
	}
	for _, tc := range []struct {
		method, path, role string
		want               int
	}{
		{http.MethodPost, "/api/agents/host-a/diagnostics/bundle", "operator", http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/agents/host-a/diagnostics/other", "operator", http.StatusNotFound},
		{http.MethodGet, "/api/agents/missing/diagnostics/bundle", "operator", http.StatusNotFound},
		{http.MethodGet, "/api/agents/host-b/diagnostics/bundle", "operator", http.StatusNotFound},
	} {
		if rec := callAgent(tc.method, tc.path, "", "op-a", tc.role, "tenant-a"); rec.Code != tc.want {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
}

func TestRedactDiagnosticTextPatterns(t *testing.T) {
	input := "line1 token=abc123secret\nline2 Authorization: Bearer abcdefghijklmnop\nline3 postgres://u:p@db/x\nline4 ok"
	out, count := redactDiagnosticText(input)
	if count < 3 || strings.Contains(out, "abc123secret") || strings.Contains(out, "abcdefghijklmnop") || strings.Contains(out, "u:p@db") {
		t.Fatalf("redaction out=%q count=%d", out, count)
	}
	if !strings.Contains(out, "line4 ok") || !strings.Contains(out, "<redacted>") {
		t.Fatalf("redaction kept context? %q", out)
	}
	if same, n := redactDiagnosticText("nothing secret here"); same != "nothing secret here" || n != 0 {
		t.Fatalf("clean text changed=%q count=%d", same, n)
	}
}

func TestRedactDiagnosticTextCorpus(t *testing.T) {
	pem := "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEline\n-----END RSA " + "PRIVATE KEY-----"
	cases := []struct {
		name, input, secret, marker string
	}{
		{"bearer", "Authorization: Bearer " + "abcdef1234567890abcdef", "abcdef1234567890abcdef", "<redacted>"},
		{"api-key", "api_key=" + "abc123secret", "abc123secret", "<redacted>"},
		{"passphrase", "passphrase=" + "swordfish123", "swordfish123", "<redacted>"},
		{"url-credentials", "postgres://u:" + "secretpw" + "@db/x", "secretpw@db", "<redacted>@"},
		{"private-key", pem, "MIIEline", "<redacted-private-key>"},
		{"openai-key", "sk-" + "proj-1234567890abcdefghij", "sk-proj-1234567890abcdefghij", "<redacted>"},
		{"github-classic", "ghp_" + "abcdefghijklmnopqrstuvwxyz", "ghp_abcdefghijklmnopqrstuvwxyz", "<redacted>"},
		{"github-pat", "github_pat_" + "11ABCDEFG0123456789_abcdefghij", "github_pat_11ABCDEFG0123456789_abcdefghij", "<redacted>"},
		{"slack", "xoxb-" + "1234567890-abcdefghij", "xoxb-1234567890-abcdefghij", "<redacted>"},
		{"aws-access", "AKIA" + "IOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE", "<redacted>"},
		{"aws-temp", "ASIA" + "IOSFODNN7EXAMPLE", "ASIAIOSFODNN7EXAMPLE", "<redacted>"},
		{"janus-api-token", "jn_" + "abcdefghijklmnopqrstuvwxyz", "jn_abcdefghijklmnopqrstuvwxyz", "<redacted>"},
		{"jwt", "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiJhbGljZSJ9." + "c2lnbmF0dXJlMTIzNDU2", "c2lnbmF0dXJlMTIzNDU2", "<redacted>"},
		{"email", "contact alice@" + "example.com", "alice@example.com", "<redacted-email>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, count := redactDiagnosticText("prefix " + tc.input + " suffix")
			if count < 1 || strings.Contains(out, tc.secret) || !strings.Contains(out, tc.marker) {
				t.Fatalf("redaction out=%q count=%d", out, count)
			}
			if !strings.Contains(out, "prefix ") || !strings.Contains(out, " suffix") {
				t.Fatalf("redaction lost benign context: %q", out)
			}
		})
	}
	safe := "host=prod-01 status=ok RSA-2048 owner alice"
	if out, count := redactDiagnosticText(safe); out != safe || count != 0 {
		t.Fatalf("clean text changed out=%q count=%d", out, count)
	}
}
