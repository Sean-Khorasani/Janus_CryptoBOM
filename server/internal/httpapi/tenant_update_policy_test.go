package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type updatePolicyMockStore struct {
	*handlerMockStore
	policies map[string]*store.AgentUpdatePolicy
	audits   []store.AuditLog
}

func newUpdatePolicyMockStore() *updatePolicyMockStore {
	return &updatePolicyMockStore{
		handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}},
		policies:         map[string]*store.AgentUpdatePolicy{},
	}
}

func (m *updatePolicyMockStore) GetAgentUpdatePolicy(_ context.Context, tenantID string) (*store.AgentUpdatePolicy, error) {
	if p, ok := m.policies[tenantID]; ok {
		c := *p
		return &c, nil
	}
	return store.DefaultAgentUpdatePolicy(tenantID), nil
}

func (m *updatePolicyMockStore) UpsertAgentUpdatePolicy(_ context.Context, tenantID string, p *store.AgentUpdatePolicy, updatedBy string) error {
	c := *p
	c.TenantID = tenantID
	c.UpdatedBy = updatedBy
	m.policies[tenantID] = &c
	return nil
}

func (m *updatePolicyMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func decodeJSONMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON: %v (%s)", err, rec.Body.String())
	}
	return out
}

func TestTenantUpdatePolicyAPIValidationIsolationAudit(t *testing.T) {
	st := newUpdatePolicyMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	// Defaults for any authenticated user in the tenant.
	rec := httptest.NewRecorder()
	api.tenantUpdatePolicy(rec, iamCtxRequest(http.MethodGet, "/api/tenant/update-policy", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("default policy GET: %d %s", rec.Code, rec.Body.String())
	}
	def := decodeJSONMap(t, rec)
	if def["channel"] != "stable" || def["rollout_percent"] != float64(100) || def["paused"] != false || def["tenant_id"] != "tenant-a" {
		t.Fatalf("default policy = %v", def)
	}

	// Non-admins cannot update.
	for _, role := range []string{"viewer", "operator"} {
		rec = httptest.NewRecorder()
		api.tenantUpdatePolicy(rec, iamCtxRequest(http.MethodPut, "/api/tenant/update-policy",
			`{"rollout_percent":10}`, "u", role, "tenant-a"))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s update: got %d, want 403", role, rec.Code)
		}
	}

	// Admin partial update keeps unspecified fields; validates ranges/channel.
	rec = httptest.NewRecorder()
	api.tenantUpdatePolicy(rec, iamCtxRequest(http.MethodPut, "/api/tenant/update-policy",
		`{"rollout_percent":25}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin update: %d %s", rec.Code, rec.Body.String())
	}
	pol := decodeJSONMap(t, rec)
	if pol["channel"] != "stable" || pol["rollout_percent"] != float64(25) || pol["paused"] != false || pol["updated_by"] != "admin-a" {
		t.Fatalf("updated policy = %v", pol)
	}
	for _, body := range []string{
		`{"channel":"Bad Channel"}`,
		`{"channel":""}`,
		`{"rollout_percent":-1}`,
		`{"rollout_percent":101}`,
		`not-json`,
	} {
		rec = httptest.NewRecorder()
		api.tenantUpdatePolicy(rec, iamCtxRequest(http.MethodPut, "/api/tenant/update-policy", body, "admin-a", "admin", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid policy %q: got %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	api.tenantUpdatePolicy(rec, iamCtxRequest(http.MethodPut, "/api/tenant/update-policy",
		`{"channel":"canary","paused":true}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("canary update: %d %s", rec.Code, rec.Body.String())
	}
	pol = decodeJSONMap(t, rec)
	if pol["channel"] != "canary" || pol["paused"] != true || pol["rollout_percent"] != float64(25) {
		t.Fatalf("canary policy = %v", pol)
	}
	// Tenant isolation: tenant-b remains default.
	rec = httptest.NewRecorder()
	api.tenantUpdatePolicy(rec, iamCtxRequest(http.MethodGet, "/api/tenant/update-policy", "", "viewer-b", "viewer", "tenant-b"))
	other := decodeJSONMap(t, rec)
	if other["channel"] != "stable" || other["paused"] != false || other["rollout_percent"] != float64(100) {
		t.Fatalf("tenant-b policy leaked tenant-a changes: %v", other)
	}
	// Method gate + audit entries.
	rec = httptest.NewRecorder()
	api.tenantUpdatePolicy(rec, iamCtxRequest(http.MethodDelete, "/api/tenant/update-policy", "", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE policy: got %d, want 405", rec.Code)
	}
	found := false
	for _, al := range st.audits {
		if al.Action == "AGENT_UPDATE_POLICY_UPDATE" && al.Username == "admin-a" && al.TenantID == "tenant-a" &&
			containsStr(al.Details, "channel=canary") &&
			containsStr(al.Details, "rollout_percent=25") &&
			containsStr(al.Details, "paused=true") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing canary AGENT_UPDATE_POLICY_UPDATE audit entry: %+v", st.audits)
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestAgentUpdateRolloutHelper(t *testing.T) {
	pol := &store.AgentUpdatePolicy{Channel: "stable", RolloutPercent: 100}
	if !agentUpdateRolloutEligible(pol, "host-1", "", "0.15.0") {
		t.Fatal("100% stable policy should allow default channel")
	}
	if agentUpdateRolloutEligible(pol, "host-1", "canary", "0.15.0") {
		t.Fatal("channel mismatch must be ineligible")
	}
	pol.Paused = true
	if agentUpdateRolloutEligible(pol, "host-1", "stable", "0.15.0") {
		t.Fatal("paused policy must be ineligible")
	}
	pol.Paused = false
	pol.RolloutPercent = 0
	if agentUpdateRolloutEligible(pol, "host-1", "stable", "0.15.0") {
		t.Fatal("0% rollout must be ineligible")
	}
	pol.RolloutPercent = 50
	allowed, denied := 0, 0
	for i := 0; i < 200; i++ {
		host := "host-" + intStr(int64(i))
		if agentUpdateRolloutEligible(pol, host, "stable", "0.15.0") {
			allowed++
		} else {
			denied++
		}
	}
	if allowed == 0 || denied == 0 || allowed < 50 || allowed > 150 {
		t.Fatalf("50%% rollout distribution unexpected: allowed=%d denied=%d", allowed, denied)
	}
	// Deterministic for same inputs.
	first := agentUpdateRolloutEligible(pol, "host-42", "stable", "0.15.0")
	for i := 0; i < 5; i++ {
		if agentUpdateRolloutEligible(pol, "host-42", "stable", "0.15.0") != first {
			t.Fatal("rollout eligibility must be deterministic")
		}
	}
}

func TestAgentUpgradeRespectsTenantRolloutPolicyAndAudit(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string][]byte{
		"janus-agent-linux-amd64":       []byte("linux-v2"),
		"janus-agent-windows-amd64.exe": []byte("windows-v2"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	st := newUpdatePolicyMockStore()
	st.hostTenants["host-a"] = "tenant-a"
	st.hostTenants["host-b"] = "tenant-b"
	st.policies["tenant-a"] = &store.AgentUpdatePolicy{
		TenantID: "tenant-a", Channel: "canary", RolloutPercent: 50, Paused: false,
	}
	api := &API{
		store: st,
		cfg: config.Config{
			CommandSigningKey:  key,
			AgentUpdateDir:     dir,
			AgentUpdateVersion: "0.15.0",
		},
	}
	// Large rollout so host-a bucket is either eligible or not; test both
	// channels and the full 100% stable policy deterministically.
	request := func(query string) map[string]any {
		rec := httptest.NewRecorder()
		api.agentUpgradeInfo(rec, httptest.NewRequest(http.MethodGet, "/api/agent/upgrade?"+query, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("upgrade info %q: %d %s", query, rec.Code, rec.Body.String())
		}
		return decodeJSONMap(t, rec)
	}
	// tenant-a requires canary + 50% bucket; stable agent is ineligible.
	stable := request("host_uuid=host-a&channel=stable&agent_version=0.14.0")
	rp, _ := stable["rollout_policy"].(map[string]any)
	if rp["eligible"] != false || stable["auto_upgrade_available"] != false {
		t.Fatalf("stable agent on canary policy should be ineligible: %v", stable)
	}
	if arts, _ := stable["artifacts"].([]any); len(arts) != 0 {
		t.Fatalf("ineligible agent received artifacts: %v", stable["artifacts"])
	}
	// Ineligible response still carries a valid signature over the manifest.
	manifest, _ := stable["signed_manifest"].(string)
	sig, _ := stable["manifest_signature"].(string)
	if manifest == "" || signManifestTest(key, manifest) != sig {
		t.Fatal("ineligible update response manifest signature invalid")
	}

	// tenant-b default policy (stable, 100%) receives artifacts.
	allowed := request("host_uuid=host-b&channel=stable&agent_version=0.14.0")
	rpb, _ := allowed["rollout_policy"].(map[string]any)
	if rpb["eligible"] != true || allowed["auto_upgrade_available"] != true {
		t.Fatalf("tenant-b default policy should be eligible: %v", allowed)
	}
	if arts, _ := allowed["artifacts"].([]any); len(arts) != 2 {
		t.Fatalf("eligible agent artifacts = %v", allowed["artifacts"])
	}
	if allowed["recommended_version"] != "0.15.0" {
		t.Fatalf("recommended_version = %v", allowed["recommended_version"])
	}

	// Update tenant-a to 100% canary: canary host becomes eligible.
	st.policies["tenant-a"] = &store.AgentUpdatePolicy{TenantID: "tenant-a", Channel: "canary", RolloutPercent: 100}
	canary := request("host_uuid=host-a&channel=canary&agent_version=0.14.0")
	if rp, _ := canary["rollout_policy"].(map[string]any); rp["eligible"] != true || canary["auto_upgrade_available"] != true {
		t.Fatalf("canary host at 100%% should be eligible: %v", canary)
	}
	// Paused blocks everyone in that tenant.
	st.policies["tenant-a"] = &store.AgentUpdatePolicy{TenantID: "tenant-a", Channel: "canary", RolloutPercent: 100, Paused: true}
	paused := request("host_uuid=host-a&channel=canary&agent_version=0.14.0")
	if paused["auto_upgrade_available"] != false {
		t.Fatalf("paused policy should withhold updates: %v", paused)
	}
	// Unknown host falls back to default tenant policy (stable, 100%) and is eligible.
	unknown := request("host_uuid=unknown-host&channel=stable")
	if rp, _ := unknown["rollout_policy"].(map[string]any); rp["eligible"] != true {
		t.Fatalf("unknown host fallback should use default tenant: %v", unknown)
	}
	// Dashboard JWT caller (no host_uuid) is not rollout-gated and sees policy summary.
	rec := httptest.NewRecorder()
	api.agentUpgradeInfo(rec, iamCtxRequest(http.MethodGet, "/api/agent/upgrade", "", "admin-a", "admin", "tenant-a"))
	dash := decodeJSONMap(t, rec)
	if dash["auto_upgrade_available"] != true && dash["auto_upgrade_available"] != false {
		t.Fatalf("dashboard response malformed: %v", dash)
	}
	// Tenant policy update audit checked via the policy handler itself.
	rec = httptest.NewRecorder()
	api.tenantUpdatePolicy(rec, iamCtxRequest(http.MethodPut, "/api/tenant/update-policy",
		`{"rollout_percent":75,"paused":false}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT policy for audit: %d %s", rec.Code, rec.Body.String())
	}
	if len(st.audits) == 0 || st.audits[len(st.audits)-1].Action != "AGENT_UPDATE_POLICY_UPDATE" {
		t.Fatalf("policy update audit missing: %+v", st.audits)
	}
}
