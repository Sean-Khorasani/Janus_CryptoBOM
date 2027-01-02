package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type updatePolicyMockStore struct {
	*handlerMockStore
	policies     map[string]*store.AgentUpdatePolicy
	groups       map[string][]store.AgentGroup
	groupsByHost map[string][]string
	audits       []store.AuditLog
}

func newUpdatePolicyMockStore() *updatePolicyMockStore {
	return &updatePolicyMockStore{
		handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}},
		policies:         map[string]*store.AgentUpdatePolicy{},
		groups:           map[string][]store.AgentGroup{},
		groupsByHost:     map[string][]string{},
	}
}

func (m *updatePolicyMockStore) ListAgentGroupsForTenant(_ context.Context, tenantID string) ([]store.AgentGroup, error) {
	return append([]store.AgentGroup(nil), m.groups[tenantID]...), nil
}

func (m *updatePolicyMockStore) AgentGroupIDsForHost(_ context.Context, tenantID, hostUUID string) ([]string, error) {
	return append([]string(nil), m.groupsByHost[tenantID+"|"+hostUUID]...), nil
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
	if p.TargetGroupIDs != nil {
		c.TargetGroupIDs = append([]string(nil), p.TargetGroupIDs...)
	}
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
		`{"maintenance_start":"02:00"}`,
		`{"maintenance_end":"04:00"}`,
		`{"maintenance_start":"24:00","maintenance_end":"04:00"}`,
		`{"maintenance_start":"2:00","maintenance_end":"04:00"}`,
		`{"maintenance_start":"02:00","maintenance_end":"02:00"}`,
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
		`{"channel":"canary","paused":true,"maintenance_start":"22:00","maintenance_end":"02:00"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("canary update: %d %s", rec.Code, rec.Body.String())
	}
	pol = decodeJSONMap(t, rec)
	if pol["channel"] != "canary" || pol["paused"] != true || pol["rollout_percent"] != float64(25) ||
		pol["maintenance_start"] != "22:00" || pol["maintenance_end"] != "02:00" {
		t.Fatalf("canary policy = %v", pol)
	}
	// Window can be cleared by sending both fields empty.
	rec = httptest.NewRecorder()
	api.tenantUpdatePolicy(rec, iamCtxRequest(http.MethodPut, "/api/tenant/update-policy",
		`{"maintenance_start":"","maintenance_end":""}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("clear maintenance window: %d %s", rec.Code, rec.Body.String())
	}
	cleared := decodeJSONMap(t, rec)
	if _, ok := cleared["maintenance_start"]; ok {
		t.Fatalf("maintenance window was not cleared: %v", cleared)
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
			containsStr(al.Details, "paused=true") &&
			containsStr(al.Details, "maintenance=22:00-02:00") {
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
	// Maintenance windows are evaluated in UTC and may wrap midnight.
	at := func(h, m int) time.Time {
		return time.Date(2027, 1, 1, h, m, 0, 0, time.UTC)
	}
	windowed := &store.AgentUpdatePolicy{
		Channel: "stable", RolloutPercent: 100,
		MaintenanceStart: "02:00", MaintenanceEnd: "04:00",
	}
	for _, tc := range []struct {
		when time.Time
		open bool
	}{
		{at(1, 59), false}, {at(2, 0), true}, {at(3, 59), true}, {at(4, 0), false}, {at(12, 0), false},
	} {
		if got := agentMaintenanceWindowOpen(windowed, tc.when); got != tc.open {
			t.Fatalf("window 02:00-04:00 at %s open=%v want %v", tc.when.Format("15:04"), got, tc.open)
		}
		if got := agentUpdateRolloutEligibleAt(windowed, "host-1", "stable", "0.15.0", tc.when); got != tc.open {
			t.Fatalf("eligibility window 02:00-04:00 at %s = %v want %v", tc.when.Format("15:04"), got, tc.open)
		}
	}
	overnight := &store.AgentUpdatePolicy{
		Channel: "stable", RolloutPercent: 100,
		MaintenanceStart: "22:00", MaintenanceEnd: "02:00",
	}
	for _, tc := range []struct {
		when time.Time
		open bool
	}{
		{at(21, 59), false}, {at(22, 0), true}, {at(0, 30), true}, {at(1, 59), true}, {at(2, 0), false}, {at(12, 0), false},
	} {
		if got := agentMaintenanceWindowOpen(overnight, tc.when); got != tc.open {
			t.Fatalf("overnight window at %s open=%v want %v", tc.when.Format("15:04"), got, tc.open)
		}
	}
	pausedWindowed := *windowed
	pausedWindowed.Paused = true
	if agentUpdateRolloutEligibleAt(&pausedWindowed, "host-1", "stable", "0.15.0", at(3, 0)) {
		t.Fatal("paused policy must override an open maintenance window")
	}
	// Malformed windows fail open (eligibility is still bounded by rollout rules).
	badWindow := &store.AgentUpdatePolicy{Channel: "stable", RolloutPercent: 100, MaintenanceStart: "bad", MaintenanceEnd: "04:00"}
	if !agentMaintenanceWindowOpen(badWindow, at(12, 0)) {
		t.Fatal("malformed maintenance window should not block updates")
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
	// Outside the maintenance window the update is withheld and the response
	// reports the window state; clearing the window restores eligibility.
	nowUTC := time.Now().UTC()
	st.policies["tenant-a"] = &store.AgentUpdatePolicy{
		TenantID: "tenant-a", Channel: "canary", RolloutPercent: 100,
		MaintenanceStart: nowUTC.Add(2 * time.Hour).Format("15:04"),
		MaintenanceEnd:   nowUTC.Add(3 * time.Hour).Format("15:04"),
	}
	closed := request("host_uuid=host-a&channel=canary&agent_version=0.14.0")
	crp, _ := closed["rollout_policy"].(map[string]any)
	if closed["auto_upgrade_available"] != false || crp["eligible"] != false || crp["maintenance_open"] != false {
		t.Fatalf("maintenance window should withhold update: %v", closed)
	}
	st.policies["tenant-a"] = &store.AgentUpdatePolicy{TenantID: "tenant-a", Channel: "canary", RolloutPercent: 100}
	open := request("host_uuid=host-a&channel=canary&agent_version=0.14.0")
	orp, _ := open["rollout_policy"].(map[string]any)
	if open["auto_upgrade_available"] != true || orp["eligible"] != true || orp["maintenance_open"] != true {
		t.Fatalf("cleared maintenance window should allow update: %v", open)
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

func TestTenantUpdatePolicyGroupTargetingAndEligibility(t *testing.T) {
	st := newUpdatePolicyMockStore()
	st.groups["tenant-a"] = []store.AgentGroup{
		{GroupID: "g1", TenantID: "tenant-a", Name: "Finance Windows", Priority: 10, Enabled: true},
		{GroupID: "g2", TenantID: "tenant-a", Name: "Engineering", Priority: 20, Enabled: true},
	}
	st.groups["tenant-b"] = []store.AgentGroup{
		{GroupID: "g3", TenantID: "tenant-b", Name: "Other tenant", Priority: 10, Enabled: true},
	}
	api := &API{store: st, revoked: newRevocationCache()}
	callPolicy := func(method, body, role, tenant string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.tenantUpdatePolicy(rec, iamCtxRequest(method, "/api/tenant/update-policy", body, "admin-a", role, tenant))
		return rec
	}

	// Default response includes an empty target group list.
	rec := callPolicy(http.MethodGet, "", "viewer", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"target_group_ids":[]`) {
		t.Fatalf("default policy = %d %s", rec.Code, rec.Body.String())
	}
	// Viewer cannot set target groups.
	if rec := callPolicy(http.MethodPut, `{"target_group_ids":["g1"]}`, "operator", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin target groups = %d", rec.Code)
	}
	// Invalid entries, caps, and unknown/cross-tenant group IDs are rejected.
	for _, tc := range []struct {
		body string
		msg  string
	}{
		{`{"target_group_ids":[""]}`, "target_group_ids entries"},
		{`{"target_group_ids":["bad\u0007id"]}`, "target_group_ids entries"},
		{`{"target_group_ids":["` + strings.Repeat("x", 129) + `"]}`, "target_group_ids entries"},
		{`{"target_group_ids":["g3"]}`, "unknown target_group_ids entry: g3"},
		{`{"target_group_ids":["missing"]}`, "unknown target_group_ids entry: missing"},
	} {
		if rec := callPolicy(http.MethodPut, tc.body, "admin", "tenant-a"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.msg) {
			t.Fatalf("bad target groups %s = %d %s", tc.body, rec.Code, rec.Body.String())
		}
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = fmt.Sprintf("g-%d", i)
	}
	manyBody, _ := json.Marshal(map[string]any{"target_group_ids": many})
	if rec := callPolicy(http.MethodPut, string(manyBody), "admin", "tenant-a"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "at most 50") {
		t.Fatalf("too many target groups = %d %s", rec.Code, rec.Body.String())
	}

	// Set target groups with whitespace/dedupe; audit records target groups.
	rec = callPolicy(http.MethodPut, `{"target_group_ids":[" g1 ","g1","g2"],"rollout_percent":25}`, "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("set target groups = %d %s", rec.Code, rec.Body.String())
	}
	var saved store.AgentUpdatePolicy
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if strings.Join(saved.TargetGroupIDs, ",") != "g1,g2" || saved.RolloutPercent != 25 {
		t.Fatalf("saved targeted policy = %+v", saved)
	}
	lastAudit := st.audits[len(st.audits)-1]
	if lastAudit.Action != "AGENT_UPDATE_POLICY_UPDATE" ||
		!strings.Contains(lastAudit.Details, "rollout_percent=25") ||
		!strings.HasSuffix(lastAudit.Details, "target_groups=g1,g2") {
		t.Fatalf("targeted policy audit = %+v", lastAudit)
	}

	// Omitted target_group_ids preserves existing selection; explicit [] clears to all.
	rec = callPolicy(http.MethodPut, `{"rollout_percent":50}`, "admin", "tenant-a")
	var preserved store.AgentUpdatePolicy
	_ = json.Unmarshal(rec.Body.Bytes(), &preserved)
	if rec.Code != http.StatusOK || strings.Join(preserved.TargetGroupIDs, ",") != "g1,g2" {
		t.Fatalf("preserved target groups = %d %+v", rec.Code, preserved.TargetGroupIDs)
	}
	rec = callPolicy(http.MethodPut, `{"target_group_ids":[]}`, "admin", "tenant-a")
	var cleared store.AgentUpdatePolicy
	_ = json.Unmarshal(rec.Body.Bytes(), &cleared)
	if rec.Code != http.StatusOK || len(cleared.TargetGroupIDs) != 0 || !strings.HasSuffix(st.audits[len(st.audits)-1].Details, "target_groups=all") {
		t.Fatalf("cleared target groups = %d %+v audit=%+v", rec.Code, cleared.TargetGroupIDs, st.audits[len(st.audits)-1])
	}

	// Pure eligibility helper: group mismatch withholds even at 100%.
	pol := &store.AgentUpdatePolicy{TenantID: "tenant-a", Channel: "stable", RolloutPercent: 100, TargetGroupIDs: []string{"g1", "g2"}}
	now := time.Now().UTC()
	if !agentUpdateRolloutEligibleWithGroups(pol, "host-1", "stable", "9.9.9", now, []string{"g1"}) {
		t.Fatal("host in target group should be eligible")
	}
	if agentUpdateRolloutEligibleWithGroups(pol, "host-2", "stable", "9.9.9", now, []string{"g3"}) {
		t.Fatal("host outside target groups must be ineligible")
	}
	if agentUpdateRolloutEligibleWithGroups(pol, "host-3", "stable", "9.9.9", now, nil) {
		t.Fatal("host with no groups must be ineligible when target groups set")
	}
	if agentUpdateRolloutEligibleAt(pol, "host-1", "stable", "9.9.9", now) {
		t.Fatal("legacy helper without group IDs must fail closed when target groups set")
	}

	// Agent upgrade manifest enforces target group membership per host.
	st.policies["tenant-a"] = &store.AgentUpdatePolicy{
		TenantID: "tenant-a", Channel: "stable", RolloutPercent: 100,
		TargetGroupIDs: []string{"g1"},
	}
	st.groupsByHost["tenant-a|host-1"] = []string{"g1", "other"}
	st.groupsByHost["tenant-a|host-2"] = []string{"g2"}
	api.cfg = config.Config{AgentUpdateVersion: "9.9.9", CommandSigningKey: []byte("update-signing-key-0123456789abcdef")}
	fetch := func(query string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		api.agentUpgradeInfo(rec, iamCtxRequest(http.MethodGet, "/api/agent/upgrade?"+query, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("upgrade info %s = %d %s", query, rec.Code, rec.Body.String())
		}
		return decodeJSONMap(t, rec)
	}
	host1 := fetch("host_uuid=host-1&channel=stable")
	rp1, _ := host1["rollout_policy"].(map[string]any)
	if rp1["eligible"] != true || host1["recommended_version"] != "9.9.9" {
		t.Fatalf("host-1 rollout = %+v", host1)
	}
	if groups, ok := rp1["target_group_ids"].([]any); !ok || len(groups) != 1 || groups[0] != "g1" {
		t.Fatalf("host-1 rollout target groups = %+v", rp1)
	}
	host2 := fetch("host_uuid=host-2&channel=stable")
	rp2, _ := host2["rollout_policy"].(map[string]any)
	if rp2["eligible"] != false || host2["auto_upgrade_available"] != false || !strings.Contains(host2["note"].(string), "withheld") {
		t.Fatalf("host-2 rollout = %+v", host2)
	}
	host3 := fetch("host_uuid=host-3&channel=stable")
	if rp3, _ := host3["rollout_policy"].(map[string]any); rp3["eligible"] != false {
		t.Fatalf("host-3 rollout = %+v", host3)
	}
	// Dashboard requests without host_uuid are not rollout-gated.
	dash := fetch("")
	if rp, _ := dash["rollout_policy"].(map[string]any); rp["eligible"] != true {
		t.Fatalf("dashboard rollout = %+v", dash)
	}
}
