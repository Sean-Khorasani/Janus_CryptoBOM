package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

func TestSOCCasesBulkUpdateWorkflowValidationAndAudit(t *testing.T) {
	st := newSOCCaseMockStore()
	st.cases["tenant-a"] = []store.SOCCase{
		{CaseID: "case-1", TenantID: "tenant-a", Title: "Legacy RSA", Status: "new", Priority: "high", Queue: "triage", Assignee: "alice", FindingIDs: []string{"f-1"}, CreatedBy: "alice"},
		{CaseID: "case-2", TenantID: "tenant-a", Title: "Weak hash", Status: "triaged", Priority: "medium", Queue: "incident", Assignee: "bob", FindingIDs: []string{}, CreatedBy: "bob"},
		{CaseID: "case-3", TenantID: "tenant-a", Title: "Pending approval case", Status: "pending_approval", Priority: "low", Queue: "triage", Assignee: "carol", FindingIDs: []string{}, CreatedBy: "carol"},
	}
	st.cases["tenant-b"] = []store.SOCCase{
		{CaseID: "case-other", TenantID: "tenant-b", Title: "Other tenant case", Status: "new", Priority: "low", Queue: "triage", FindingIDs: []string{}, CreatedBy: "bob"},
	}
	st.approvals["tenant-a"] = map[string][]store.CaseApproval{
		"case-3": {{TenantID: "tenant-a", CaseID: "case-3", Approver: "admin-1", Decision: "approve", Note: "ok", CreatedAt: time.Now().UTC()}},
	}
	st.approvalPolicies["tenant-a"] = store.CaseApprovalPolicy{TenantID: "tenant-a", RequiredApprovals: 2}
	api := &API{store: st, wsHub: ws.New()}

	do := func(method, body, role, tenant string) *httptest.ResponseRecorder {
		req := iamCtxRequest(method, "/api/cases/bulk-update", body, "operator-a", role, tenant)
		rec := httptest.NewRecorder()
		api.socCasesBulkUpdate(rec, req)
		return rec
	}

	// Method and role gates.
	if rec := do(http.MethodGet, "", "operator", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET bulk-update = %d, want 405", rec.Code)
	}
	if rec := do(http.MethodPost, `{"case_ids":["case-1"],"status":"closed"}`, "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer bulk-update = %d, want 403", rec.Code)
	}

	// Validation errors leave cases untouched.
	for _, tc := range []struct {
		name string
		body string
		want int
		text string
	}{
		{"malformed JSON", `not-json`, http.StatusBadRequest, "invalid JSON"},
		{"no case ids", `{"status":"closed"}`, http.StatusBadRequest, "case_ids is required"},
		{"empty case ids", `{"case_ids":[],"status":"closed"}`, http.StatusBadRequest, "case_ids is required"},
		{"blank case id", `{"case_ids":["   "],"status":"closed"}`, http.StatusBadRequest, "case_ids must contain"},
		{"overlong case id", `{"case_ids":["` + strings.Repeat("c", 129) + `"],"status":"closed"}`, http.StatusBadRequest, "case_ids must contain"},
		{"no fields", `{"case_ids":["case-1"]}`, http.StatusBadRequest, "at least one of status"},
		{"bad status", `{"case_ids":["case-1"],"priority":"high","status":"bogus"}`, http.StatusBadRequest, "status must be one of"},
		{"legacy hyphen status", `{"case_ids":["case-1"],"status":"in-progress"}`, http.StatusBadRequest, "status must be one of"},
		{"bad priority", `{"case_ids":["case-1"],"priority":"urgent"}`, http.StatusBadRequest, "priority must be one of"},
		{"empty queue", `{"case_ids":["case-1"],"queue":"  "}`, http.StatusBadRequest, "queue must be 1-64"},
		{"long queue", `{"case_ids":["case-1"],"queue":"` + strings.Repeat("q", 65) + `"}`, http.StatusBadRequest, "queue must be 1-64"},
		{"long assignee", `{"case_ids":["case-1"],"assignee":"` + strings.Repeat("a", 121) + `"}`, http.StatusBadRequest, "assignee must be at most"},
		{"control assignee", `{"case_ids":["case-1"],"assignee":"bad\nname"}`, http.StatusBadRequest, "assignee must be at most"},
	} {
		if rec := do(http.MethodPost, tc.body, "operator", "tenant-a"); rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.text) {
			t.Fatalf("%s: status = %d body=%s, want %d containing %q", tc.name, rec.Code, rec.Body.String(), tc.want, tc.text)
		}
	}
	tooMany := make([]string, 101)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf(`"c-%d"`, i)
	}
	if rec := do(http.MethodPost, `{"case_ids":[`+strings.Join(tooMany, ",")+`],"status":"closed"}`, "operator", "tenant-a"); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("101 case ids = %d, want 422", rec.Code)
	}
	// Oversized body -> 413 request_body_too_large.
	big := `{"case_ids":["case-1"],"queue":"` + strings.Repeat("q", 70<<10) + `"}`
	if rec := do(http.MethodPost, big, "operator", "tenant-a"); rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "request_body_too_large") {
		t.Fatalf("oversized bulk body = %d %s, want 413", rec.Code, rec.Body.String())
	}

	// Missing or cross-tenant IDs return 404 and change nothing (atomic).
	for _, ids := range []string{`["case-1","missing"]`, `["case-1","case-other"]`} {
		rec := do(http.MethodPost, `{"case_ids":`+ids+`,"status":"closed"}`, "operator", "tenant-a")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("bulk ids %s = %d %s, want 404", ids, rec.Code, rec.Body.String())
		}
	}
	if got := st.cases["tenant-a"][0]; got.Status != "new" || got.Priority != "high" || got.Assignee != "alice" {
		t.Fatalf("case-1 mutated by failed atomic bulk request: %+v", got)
	}
	if got := st.cases["tenant-b"][0]; got.Status != "new" {
		t.Fatalf("cross-tenant case mutated: %+v", got)
	}

	// Successful multi-field update over two cases with deduped IDs.
	rec := do(http.MethodPost, `{"case_ids":["case-1","case-2","case-1"],"status":"in_progress","priority":"critical","assignee":"dave"}`, "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk update = %d %s", rec.Code, rec.Body.String())
	}
	for _, want := range []string{`"updated":2`, `"case_ids":["case-1","case-2"]`, `"fields":["status=in_progress","priority=critical","assignee=dave"]`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("bulk response missing %s: %s", want, rec.Body.String())
		}
	}
	if st.cases["tenant-a"][0].Status != "in_progress" || st.cases["tenant-a"][0].Priority != "critical" || st.cases["tenant-a"][0].Assignee != "dave" || st.cases["tenant-a"][0].UpdatedBy != "operator-a" {
		t.Fatalf("case-1 after bulk update = %+v", st.cases["tenant-a"][0])
	}
	if st.cases["tenant-a"][1].Status != "in_progress" || st.cases["tenant-a"][1].Queue != "incident" || st.cases["tenant-a"][1].UpdatedBy != "operator-a" {
		t.Fatalf("case-2 after bulk update = %+v", st.cases["tenant-a"][1])
	}
	if st.cases["tenant-a"][2].Status != "pending_approval" || st.cases["tenant-a"][2].Assignee != "carol" {
		t.Fatalf("untouched case-3 modified: %+v", st.cases["tenant-a"][2])
	}
	lastAudit := st.audits[len(st.audits)-1]
	if lastAudit.Action != "CASE_BULK_UPDATE" || lastAudit.Username != "operator-a" ||
		!strings.Contains(lastAudit.Details, "updated=2") || !strings.Contains(lastAudit.Details, "status=in_progress") ||
		!strings.Contains(lastAudit.Details, "priority=critical") || !strings.Contains(lastAudit.Details, "assignee=dave") ||
		!strings.Contains(lastAudit.Details, "case_ids=case-1,case-2") {
		t.Fatalf("bulk audit = %+v", lastAudit)
	}

	// Empty assignee clears it.
	rec = do(http.MethodPost, `{"case_ids":["case-1"],"assignee":""}`, "operator", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"fields":["assignee=cleared"]`) {
		t.Fatalf("clear assignee = %d %s", rec.Code, rec.Body.String())
	}
	if st.cases["tenant-a"][0].Assignee != "" || st.cases["tenant-a"][0].Status != "in_progress" {
		t.Fatalf("case-1 after clear assignee = %+v", st.cases["tenant-a"][0])
	}

	// Entering pending_approval clears prior approval votes; updating other fields
	// on an already-pending case preserves them.
	rec = do(http.MethodPost, `{"case_ids":["case-2"],"status":"pending_approval"}`, "operator", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"updated":1`) {
		t.Fatalf("move to pending_approval = %d %s", rec.Code, rec.Body.String())
	}
	if st.cases["tenant-a"][1].Status != "pending_approval" {
		t.Fatalf("case-2 status = %q", st.cases["tenant-a"][1].Status)
	}
	rec = do(http.MethodPost, `{"case_ids":["case-3"],"assignee":"erin"}`, "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("pending case assignee update = %d %s", rec.Code, rec.Body.String())
	}
	pendingCase, _ := st.GetSOCCase(context.Background(), "tenant-a", "case-3")
	if pendingCase == nil || pendingCase.Assignee != "erin" || len(pendingCase.Approvals) != 1 || pendingCase.ApprovalCount != 1 || pendingCase.ApprovalRequired != 2 {
		t.Fatalf("pending case votes after non-status bulk update = %+v", pendingCase)
	}

	// Department-scoped sessions: in-scope succeeds; out-of-scope, mixed and stale
	// scopes fail closed with 404 and leave the out-of-scope case untouched.
	scoped := newScopedCaseMockStore()
	scopedAPI := &API{store: scoped, wsHub: ws.New()}
	scopedReq := func(body, dept string) *httptest.ResponseRecorder {
		req := iamCtxRequest(http.MethodPost, "/api/cases/bulk-update", body, "case-user", "operator", "tenant-a")
		req = withDepartmentScopeRequest(req, dept, []string{"cases:read", "cases:write"})
		r := httptest.NewRecorder()
		scopedAPI.socCasesBulkUpdate(r, req)
		return r
	}
	if r := scopedReq(`{"case_ids":["case-in"],"status":"closed"}`, "dept-root"); r.Code != http.StatusOK {
		t.Fatalf("scoped in-scope bulk = %d %s", r.Code, r.Body.String())
	}
	if scoped.cases["tenant-a"][0].Status != "closed" {
		t.Fatalf("scoped in-scope case = %+v", scoped.cases["tenant-a"][0])
	}
	for _, dept := range []string{"dept-root", "dept-missing"} {
		body := `{"case_ids":["case-out"],"status":"closed"}`
		if dept == "dept-missing" {
			body = `{"case_ids":["case-in"],"status":"closed"}`
		}
		if r := scopedReq(body, dept); r.Code != http.StatusNotFound {
			t.Fatalf("scoped dept=%s out-of-scope bulk = %d %s, want 404", dept, r.Code, r.Body.String())
		}
	}
	if scoped.cases["tenant-a"][1].Status != "new" {
		t.Fatalf("out-of-scope case mutated: %+v", scoped.cases["tenant-a"][1])
	}
	if r := scopedReq(`{"case_ids":["case-in","case-out"],"priority":"critical"}`, "dept-root"); r.Code != http.StatusNotFound {
		t.Fatalf("scoped mixed bulk = %d %s, want 404", r.Code, r.Body.String())
	}
	if scoped.cases["tenant-a"][0].Priority == "critical" {
		t.Fatalf("mixed scoped bulk partially applied: %+v", scoped.cases["tenant-a"][0])
	}
}
