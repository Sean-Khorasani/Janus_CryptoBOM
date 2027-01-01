package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type policyRevisionListResponse struct {
	Version   string                  `json:"version"`
	BuiltIn   bool                    `json:"built_in"`
	Revisions []policyRevisionSummary `json:"revisions"`
}

type policyRevisionDetailResponse struct {
	Revision policyRevisionSummary `json:"revision"`
	Profile  policy.Profile        `json:"profile"`
}

type policyDiffResponse struct {
	Version      string                `json:"version"`
	FromRevision policyRevisionSummary `json:"from_revision"`
	ToRevision   policyRevisionSummary `json:"to_revision"`
	Changes      []struct {
		Field string          `json:"field"`
		From  json.RawMessage `json:"from"`
		To    json.RawMessage `json:"to"`
	} `json:"changes"`
}

func TestTenantPolicyRevisionsDiffAndRollback(t *testing.T) {
	st := newMemoryTenantPolicyStore()
	engine := policy.NewEngine(policy.NIST2026Profile())
	api := &API{store: st, engine: engine, wsHub: ws.New()}

	// Tenant A imports revision 1 (lenient).
	yamlV1 := `version: custom
minimum_rsa_key_bits: 2048
minimum_dh_safe_prime_bits: 2048
require_tls_13: false
require_hybrid_pq_tls_13: false
preferred_kem: X25519MLKEM768
preferred_signature: ML-DSA-65
minimum_confidence: 0.5
effective_date: "2026-01-01"
framework_mappings:
  - NIST.FIPS.203
`
	req := iamCtxRequest(http.MethodPost, "/api/policies/import", yamlV1, "alice", "operator", "tenant-a")
	w := httptest.NewRecorder()
	api.importPolicy(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("import tenant-a custom: %d %s", w.Code, w.Body.String())
	}

	// Tenant B imports the same version name with different settings; must stay isolated.
	yamlB := `version: custom
minimum_rsa_key_bits: 1024
require_tls_13: false
require_hybrid_pq_tls_13: false
preferred_kem: X25519MLKEM768
preferred_signature: ML-DSA-44
minimum_confidence: 0.2
`
	req = iamCtxRequest(http.MethodPost, "/api/policies/import", yamlB, "bob", "operator", "tenant-b")
	w = httptest.NewRecorder()
	api.importPolicy(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("import tenant-b custom: %d %s", w.Code, w.Body.String())
	}

	// Tenant A updates to revision 2 (stricter).
	v2 := `{"minimum_rsa_key_bits":4096,"minimum_dh_safe_prime_bits":3072,"require_tls_13":true,"require_hybrid_pq_tls_13":true,"preferred_kem":"X25519MLKEM768","preferred_signature":"ML-DSA-87","minimum_confidence":0.8,"effective_date":"2027-01-01","framework_mappings":["NIST.FIPS.203","CNSA.2.0"]}`
	req = iamCtxRequest(http.MethodPut, "/api/policies/custom", v2, "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("update tenant-a custom: %d %s", w.Code, w.Body.String())
	}

	// Tenant A lists revisions newest-first with action/actor/digest.
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/revisions", "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("list tenant-a revisions: %d %s", w.Code, w.Body.String())
	}
	var listA policyRevisionListResponse
	if err := json.Unmarshal(w.Body.Bytes(), &listA); err != nil {
		t.Fatalf("decode revisions: %v", err)
	}
	if listA.BuiltIn || len(listA.Revisions) != 2 {
		t.Fatalf("tenant-a revisions = %+v", listA)
	}
	if listA.Revisions[0].Action != "update" || listA.Revisions[1].Action != "import" {
		t.Fatalf("revision actions = %+v", listA.Revisions)
	}
	if listA.Revisions[0].RevisionID <= listA.Revisions[1].RevisionID {
		t.Fatalf("revisions not newest-first: %+v", listA.Revisions)
	}
	if listA.Revisions[0].ChangedBy != "alice" || len(listA.Revisions[0].ProfileSHA256) != 64 {
		t.Fatalf("revision metadata = %+v", listA.Revisions[0])
	}
	rev1ID := listA.Revisions[1].RevisionID
	rev2ID := listA.Revisions[0].RevisionID

	// Tenant B only sees its own single revision.
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/revisions", "", "bob", "operator", "tenant-b")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("list tenant-b revisions: %d %s", w.Code, w.Body.String())
	}
	var listB policyRevisionListResponse
	if err := json.Unmarshal(w.Body.Bytes(), &listB); err != nil {
		t.Fatal(err)
	}
	if len(listB.Revisions) != 1 || listB.Revisions[0].ChangedBy != "bob" || listB.Revisions[0].RevisionID == rev1ID {
		t.Fatalf("tenant-b revisions not isolated: %+v", listB.Revisions)
	}

	// Built-in profile history reports read-only built_in with no revision writes.
	req = iamCtxRequest(http.MethodGet, "/api/policies/nist-pqc-2026.1/revisions", "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"built_in":true`) {
		t.Fatalf("built-in revisions: %d %s", w.Code, w.Body.String())
	}

	// Cross-tenant revision detail and rollback return 404; unknown version 404.
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/revisions/"+strconv.FormatInt(rev1ID, 10), "", "bob", "operator", "tenant-b")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant revision detail: %d %s", w.Code, w.Body.String())
	}
	req = iamCtxRequest(http.MethodPost, "/api/policies/custom/rollback", `{"revision_id":`+strconv.FormatInt(rev1ID, 10)+`}`, "bob", "operator", "tenant-b")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant rollback: %d %s", w.Code, w.Body.String())
	}
	req = iamCtxRequest(http.MethodGet, "/api/policies/missing/revisions", "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing revisions: %d", w.Code)
	}

	// Revision detail returns the original snapshot.
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/revisions/"+strconv.FormatInt(rev1ID, 10), "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("revision detail: %d %s", w.Code, w.Body.String())
	}
	var detail policyRevisionDetailResponse
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Profile.MinimumRSAKeyBits != 2048 || detail.Profile.RequireHybridPQTLS13 {
		t.Fatalf("revision detail profile = %+v", detail.Profile)
	}
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/revisions/abc", "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad revision id: %d", w.Code)
	}

	// Default diff compares revision 1 -> revision 2.
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/diff", "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("default diff: %d %s", w.Code, w.Body.String())
	}
	var diff policyDiffResponse
	if err := json.Unmarshal(w.Body.Bytes(), &diff); err != nil {
		t.Fatal(err)
	}
	if diff.FromRevision.RevisionID != rev1ID || diff.ToRevision.RevisionID != rev2ID {
		t.Fatalf("default diff revisions = %+v -> %+v", diff.FromRevision, diff.ToRevision)
	}
	changeByField := map[string][2]string{}
	for _, ch := range diff.Changes {
		changeByField[ch.Field] = [2]string{string(ch.From), string(ch.To)}
	}
	for _, field := range []string{"minimum_rsa_key_bits", "require_tls_13", "require_hybrid_pq_tls_13", "preferred_signature", "minimum_confidence", "effective_date", "framework_mappings"} {
		if _, ok := changeByField[field]; !ok {
			t.Fatalf("diff missing %s: %+v", field, diff.Changes)
		}
	}
	if changeByField["minimum_rsa_key_bits"] != [2]string{"2048", "4096"} {
		t.Fatalf("minimum_rsa_key_bits diff = %+v", changeByField["minimum_rsa_key_bits"])
	}
	if !strings.Contains(changeByField["framework_mappings"][1], "CNSA.2.0") {
		t.Fatalf("framework_mappings diff = %+v", changeByField["framework_mappings"])
	}
	// Explicit diff query equals default; bad/missing params rejected.
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/diff?from="+strconv.FormatInt(rev1ID, 10)+"&to="+strconv.FormatInt(rev2ID, 10), "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"field":"minimum_rsa_key_bits"`) {
		t.Fatalf("explicit diff: %d %s", w.Code, w.Body.String())
	}
	for _, path := range []string{
		"/api/policies/custom/diff?from=1",
		"/api/policies/custom/diff?from=x&to=2",
		"/api/policies/custom/diff?from=999&to=2",
	} {
		req = iamCtxRequest(http.MethodGet, path, "", "alice", "operator", "tenant-a")
		w = httptest.NewRecorder()
		api.policyByVersion(w, req)
		if w.Code != http.StatusBadRequest && w.Code != http.StatusNotFound {
			t.Fatalf("diff %s: got %d %s", path, w.Code, w.Body.String())
		}
	}

	// Activate tenant A's profile, then rollback restores revision 1 content as a
	// new revision and audits.
	req = iamCtxRequest(http.MethodPost, "/api/policies/active", `{"version":"custom"}`, "alice", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.activePolicy(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("activate tenant-a custom: %d %s", w.Code, w.Body.String())
	}
	req = iamCtxRequest(http.MethodPost, "/api/policies/custom/rollback", `{"revision_id":`+strconv.FormatInt(rev1ID, 10)+`}`, "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("rollback: %d %s", w.Code, w.Body.String())
	}
	var rollbackResp struct {
		Status   string         `json:"status"`
		Profile  policy.Profile `json:"profile"`
		Restored int64          `json:"restored_from_revision"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rollbackResp); err != nil {
		t.Fatal(err)
	}
	if rollbackResp.Status != "ok" || rollbackResp.Restored != rev1ID || rollbackResp.Profile.MinimumRSAKeyBits != 2048 || rollbackResp.Profile.RequireHybridPQTLS13 {
		t.Fatalf("rollback response = %+v", rollbackResp)
	}
	activeA := api.activeProfileForTenant(iamCtxRequest(http.MethodGet, "/api/policies", "", "alice", "operator", "tenant-a").Context())
	if activeA.Version != "custom" || activeA.MinimumRSAKeyBits != 2048 || activeA.PreferredSignature != "ML-DSA-65" {
		t.Fatalf("tenant-a active profile after rollback = %+v", activeA)
	}
	// History now has three revisions; newest is the rollback snapshot.
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/revisions", "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if err := json.Unmarshal(w.Body.Bytes(), &listA); err != nil {
		t.Fatal(err)
	}
	if len(listA.Revisions) != 3 || listA.Revisions[0].Action != "rollback" {
		t.Fatalf("revisions after rollback = %+v", listA.Revisions)
	}
	// Tenant B was untouched by A's rollback.
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/export", "", "bob", "operator", "tenant-b")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "1024") || strings.Contains(w.Body.String(), "4096") {
		t.Fatalf("tenant-b export after tenant-a rollback: %d %s", w.Code, w.Body.String())
	}

	// Create handler records a "create" revision; rollback validation guards.
	req = iamCtxRequest(http.MethodPost, "/api/policies/create", `{"version":"fresh","preferred_kem":"ML-KEM-768","preferred_signature":"ML-DSA-65"}`, "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.createPolicy(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create fresh: %d %s", w.Code, w.Body.String())
	}
	req = iamCtxRequest(http.MethodGet, "/api/policies/fresh/revisions", "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	var freshList policyRevisionListResponse
	if err := json.Unmarshal(w.Body.Bytes(), &freshList); err != nil {
		t.Fatal(err)
	}
	if len(freshList.Revisions) != 1 || freshList.Revisions[0].Action != "create" {
		t.Fatalf("fresh revisions = %+v", freshList.Revisions)
	}
	for _, body := range []string{"", `{}`, `{"revision_id":0}`, `not-json`} {
		req = iamCtxRequest(http.MethodPost, "/api/policies/custom/rollback", body, "alice", "operator", "tenant-a")
		w = httptest.NewRecorder()
		api.policyByVersion(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("rollback body %q: got %d", body, w.Code)
		}
	}
	req = iamCtxRequest(http.MethodPost, "/api/policies/custom/rollback", `{"revision_id":99999}`, "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("rollback missing revision: %d", w.Code)
	}
	req = iamCtxRequest(http.MethodGet, "/api/policies/custom/rollback", "", "alice", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET rollback path: %d", w.Code)
	}

	// Audit records include tenant-scoped rollback with version/revision detail.
	st.mu.Lock()
	defer st.mu.Unlock()
	foundRollback := false
	for _, al := range st.audits {
		if al.Action == "ROLLBACK_POLICY_PROFILE" && al.TenantID == "tenant-a" && al.Username == "alice" &&
			strings.Contains(al.Details, "revision="+strconv.FormatInt(rev1ID, 10)) {
			foundRollback = true
		}
	}
	if !foundRollback {
		t.Fatalf("missing ROLLBACK_POLICY_PROFILE audit: %+v", st.audits)
	}
}

func TestPolicyDryRunAddedRemovedAndTenantBoundaries(t *testing.T) {
	st := newMemoryTenantPolicyStore()
	st.telemetry = []*pb.CbomTelemetryPayload{
		{
			TelemetryId: "t1",
			HostUuid:    "host-1",
			Components: []*pb.CbomComponent{{
				BomRef: "file:src/a.go",
				Name:   "a",
				Algorithms: []*pb.CryptoAlgorithm{{
					Name: "RSA", Role: pb.CryptoRoleSignature, KeyBits: 3072, Confidence: 0.5,
				}},
			}},
		},
		{
			TelemetryId: "t2",
			HostUuid:    "host-2",
			Components: []*pb.CbomComponent{{
				BomRef: "file:src/b.go",
				Name:   "b",
				Algorithms: []*pb.CryptoAlgorithm{{
					Name: "RSA", Role: pb.CryptoRoleSignature, KeyBits: 2048, Confidence: 0.5,
				}},
			}},
			// Preserved non-policy findings must survive both sides of the diff.
			Findings: []*pb.CryptoFinding{{
				FindingId: "keep-1", AssetRef: "file:src/b.go", Algorithm: "custom", PolicyRuleId: "SIDECHANNEL-001", Severity: pb.RiskSeverityMedium, Title: "preserved",
			}},
		},
	}
	engine := policy.NewEngine(policy.NIST2026Profile())
	api := &API{store: st, engine: engine, wsHub: ws.New()}

	postDryRun := func(body, tenant string) (int, map[string]any) {
		req := iamCtxRequest(http.MethodPost, "/api/policies/dry-run", body, "op", "operator", tenant)
		w := httptest.NewRecorder()
		api.policyDryRun(w, req)
		var out map[string]any
		if w.Code == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode dry-run response: %v", err)
			}
		}
		return w.Code, out
	}

	// Stricter confidence removes both active findings (plus preserved remains).
	code, out := postDryRun(`{"profile":{"version":"strict","minimum_rsa_key_bits":3072,"minimum_confidence":0.8,"require_tls_13":true,"require_hybrid_pq_tls_13":true}}`, "tenant-a")
	if code != http.StatusOK {
		t.Fatalf("strict dry-run: %d %v", code, out)
	}
	if out["current_version"] != "nist-pqc-2026.1" || out["candidate_version"] != "strict" {
		t.Fatalf("versions = %v / %v", out["current_version"], out["candidate_version"])
	}
	if out["hosts_evaluated"] != float64(2) || out["truncated"] != false {
		t.Fatalf("host stats = %v truncated=%v", out["hosts_evaluated"], out["truncated"])
	}
	currentFindings := out["current_findings"].(map[string]any)
	candidateFindings := out["candidate_findings"].(map[string]any)
	if currentFindings["total"] != float64(3) || candidateFindings["total"] != float64(1) {
		t.Fatalf("finding totals current=%v candidate=%v", currentFindings, candidateFindings)
	}
	if currentFindings["critical"] != float64(1) || currentFindings["high"] != float64(1) || currentFindings["medium"] != float64(1) {
		t.Fatalf("current severity buckets = %v", currentFindings)
	}
	if out["removed_count"] != float64(2) || out["added_count"] != float64(0) || out["unchanged"] != float64(1) || out["affected_hosts"] != float64(2) {
		t.Fatalf("strict diff counts = removed %v added %v unchanged %v affected %v", out["removed_count"], out["added_count"], out["unchanged"], out["affected_hosts"])
	}
	removed := out["removed"].([]any)
	if len(removed) != 2 {
		t.Fatalf("removed samples = %v", removed)
	}

	// Lenient tenant profile by version trades PQC-002 for PQC-001 on host-2.
	lenient := `{"minimum_rsa_key_bits":1024,"minimum_dh_safe_prime_bits":2048,"require_tls_13":true,"require_hybrid_pq_tls_13":true,"preferred_kem":"X25519MLKEM768","preferred_signature":"ML-DSA-65","minimum_confidence":0.4}`
	req := iamCtxRequest(http.MethodPut, "/api/policies/lenient", lenient, "op", "operator", "tenant-a")
	w := httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("save lenient profile: %d %s", w.Code, w.Body.String())
	}
	code, out = postDryRun(`{"version":"lenient"}`, "tenant-a")
	if code != http.StatusOK {
		t.Fatalf("lenient dry-run: %d %v", code, out)
	}
	if out["added_count"] != float64(1) || out["removed_count"] != float64(1) || out["unchanged"] != float64(2) || out["affected_hosts"] != float64(1) {
		t.Fatalf("lenient diff counts = added %v removed %v unchanged %v affected %v", out["added_count"], out["removed_count"], out["unchanged"], out["affected_hosts"])
	}
	added := out["added"].([]any)
	addedItem := added[0].(map[string]any)
	if addedItem["host_uuid"] != "host-2" || addedItem["policy_rule_id"] != "JANUS-PQC-001" {
		t.Fatalf("added sample = %v", addedItem)
	}

	// Default candidate version and max_hosts truncation.
	code, out = postDryRun(`{"profile":{"minimum_rsa_key_bits":1024},"max_hosts":1}`, "tenant-a")
	if code != http.StatusOK || out["candidate_version"] != "dry-run" || out["truncated"] != true || out["hosts_evaluated"] != float64(1) {
		t.Fatalf("truncated profile dry-run: %d %v", code, out)
	}

	// Tenant-b has no telemetry in this memory store only if cleared; use detection:
	// validation errors, missing version, wrong method, role boundary.
	if code, _ = postDryRun(`{}`, "tenant-a"); code != http.StatusBadRequest {
		t.Fatalf("missing candidate: %d", code)
	}
	req = iamCtxRequest(http.MethodPost, "/api/policies/dry-run", `{"version":"nope"}`, "op", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyDryRun(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing version: %d", w.Code)
	}
	if code, _ = postDryRun(`{"profile":{"version":"bad version"}}`, "tenant-a"); code != http.StatusBadRequest {
		t.Fatalf("invalid candidate version: %d", code)
	}
	if code, _ = postDryRun(`{"profile":{},"max_hosts":5000}`, "tenant-a"); code != http.StatusBadRequest {
		t.Fatalf("max_hosts over limit: %d", code)
	}
	if code, _ = postDryRun(`not-json`, "tenant-a"); code != http.StatusBadRequest {
		t.Fatalf("invalid JSON: %d", code)
	}
	req = iamCtxRequest(http.MethodGet, "/api/policies/dry-run", "", "op", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyDryRun(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET dry-run: %d", w.Code)
	}
	// Role gate at the registration level.
	h := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.policyDryRun))
	req = iamCtxRequest(http.MethodPost, "/api/policies/dry-run", `{"version":"lenient"}`, "viewer", "viewer", "tenant-a")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer dry-run: %d", w.Code)
	}

	// No telemetry tenant returns an empty, non-truncated preview.
	st.mu.Lock()
	st.telemetry = nil
	st.mu.Unlock()
	code, out = postDryRun(`{"version":"lenient"}`, "tenant-a")
	if code != http.StatusOK || out["hosts_evaluated"] != float64(0) || out["truncated"] != false {
		t.Fatalf("empty tenant dry-run: %d %v", code, out)
	}
	if out["current_findings"].(map[string]any)["total"] != float64(0) {
		t.Fatalf("empty tenant stats = %v", out["current_findings"])
	}
}

func TestPolicyHistoryRejectsMalformedMethods(t *testing.T) {
	st := newMemoryTenantPolicyStore()
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile()), wsHub: ws.New()}
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, "/api/policies/custom/revisions", http.StatusMethodNotAllowed},
		{http.MethodPost, "/api/policies/custom/revisions/1", http.StatusMethodNotAllowed},
		{http.MethodPost, "/api/policies/custom/diff", http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/policies/custom/rollback", http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/policies/custom/unknown", http.StatusNotFound},
		{http.MethodGet, "/api/policies/custom/revisions/1/extra", http.StatusNotFound},
	} {
		req := iamCtxRequest(tc.method, tc.path, "", "op", "operator", "tenant-a")
		w := httptest.NewRecorder()
		api.policyByVersion(w, req)
		if w.Code != tc.want {
			t.Fatalf("%s %s: got %d, want %d (%s)", tc.method, tc.path, w.Code, tc.want, w.Body.String())
		}
	}
	// Store types compile as store.Store implementations.
	var _ store.Store = (*memoryTenantPolicyStore)(nil)
}
