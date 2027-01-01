package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestCaseAssignmentRulesAndAutoAssign(t *testing.T) {
	st := newSOCCaseMockStore()
	st.cases["tenant-a"] = []store.SOCCase{
		{CaseID: "case-auto", TenantID: "tenant-a", Title: "Auto assign me", Status: "new", Priority: "high", Queue: "soc", FindingIDs: []string{}, CreatedBy: "alice"},
		{CaseID: "case-no-rule", TenantID: "tenant-a", Title: "No rule queue", Status: "new", Priority: "medium", Queue: "other", FindingIDs: []string{}, CreatedBy: "alice"},
		{CaseID: "case-closed", TenantID: "tenant-a", Title: "Closed case", Status: "closed", Priority: "low", Queue: "soc", FindingIDs: []string{}, CreatedBy: "alice"},
	}
	st.cases["tenant-b"] = []store.SOCCase{
		{CaseID: "case-b", TenantID: "tenant-b", Title: "Other case", Status: "new", Priority: "low", Queue: "soc", FindingIDs: []string{}, CreatedBy: "bob"},
	}
	api := &API{store: st, revoked: newRevocationCache()}

	w := httptest.NewRecorder()
	api.caseAssignmentRules(w, iamCtxRequest(http.MethodGet, "/api/cases/assignment-rules", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("GET empty assignment rules = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.caseAssignmentRules(w, iamCtxRequest(http.MethodPost, "/api/cases/assignment-rules", "{}", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST assignment rules collection = %d", w.Code)
	}
	// Role gates and validation matrix.
	w = httptest.NewRecorder()
	api.caseAssignmentRuleItem(w, iamCtxRequest(http.MethodPut, "/api/cases/assignment-rules/soc", `{"assignees":["alice"]}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator PUT assignment rule = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.caseAssignmentRuleItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/assignment-rules/soc", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator DELETE assignment rule = %d", w.Code)
	}
	tooMany := make([]string, 51)
	for i := range tooMany {
		tooMany[i] = "user" + strings.Repeat("x", i%5)
	}
	// Make each username distinct to avoid dedupe collapsing the list.
	for i := range tooMany {
		tooMany[i] = "user" + strings.Repeat("a", i)
	}
	tooManyJSON, _ := json.Marshal(map[string]any{"assignees": tooMany})
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodGet, "/api/cases/assignment-rules/missing", "", http.StatusNotFound},
		{http.MethodGet, "/api/cases/assignment-rules/" + strings.Repeat("q", 65), "", http.StatusBadRequest},
		{http.MethodPost, "/api/cases/assignment-rules/soc", "{}", http.StatusMethodNotAllowed},
		{http.MethodPut, "/api/cases/assignment-rules/soc", `not-json`, http.StatusBadRequest},
		{http.MethodPut, "/api/cases/assignment-rules/soc", `{"assignees":[]}`, http.StatusBadRequest},
		{http.MethodPut, "/api/cases/assignment-rules/soc", string(tooManyJSON), http.StatusBadRequest},
		{http.MethodPut, "/api/cases/assignment-rules/soc", `{"assignees":["alice","bad name"]}`, http.StatusBadRequest},
		{http.MethodPut, "/api/cases/assignment-rules/soc", `{"assignees":["alice","a,b"]}`, http.StatusBadRequest},
		{http.MethodDelete, "/api/cases/assignment-rules/soc", "", http.StatusNotFound},
	} {
		w = httptest.NewRecorder()
		api.caseAssignmentRuleItem(w, iamCtxRequest(tc.method, tc.path, tc.body, "root", "admin", "tenant-a"))
		if w.Code != tc.want {
			t.Fatalf("%s %s body=%q = %d %s, want %d", tc.method, tc.path, tc.body, w.Code, w.Body.String(), tc.want)
		}
	}

	// Admin upserts rules with dedupe/order, audits, list/isolation.
	w = httptest.NewRecorder()
	api.caseAssignmentRuleItem(w, iamCtxRequest(http.MethodPut, "/api/cases/assignment-rules/soc",
		`{"assignees":["alice","bob","alice"]}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT soc rule = %d %s", w.Code, w.Body.String())
	}
	var rule store.CaseAssignmentRule
	if err := json.Unmarshal(w.Body.Bytes(), &rule); err != nil {
		t.Fatal(err)
	}
	if rule.Queue != "soc" || strings.Join(rule.Assignees, ",") != "alice,bob" || rule.UpdatedBy != "root" || rule.UpdatedAt == nil {
		t.Fatalf("saved rule = %+v", rule)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_ASSIGNMENT_RULE_UPDATE" ||
		!strings.Contains(last.Details, "queue=soc assignees=alice,bob tenant=tenant-a") {
		t.Fatalf("rule update audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.caseAssignmentRuleItem(w, iamCtxRequest(http.MethodPut, "/api/cases/assignment-rules/triage",
		`{"assignees":["carol"]}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT triage rule = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.caseAssignmentRules(w, iamCtxRequest(http.MethodGet, "/api/cases/assignment-rules", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" ||
		!strings.Contains(w.Body.String(), `"queue":"soc"`) || !strings.Contains(w.Body.String(), `"queue":"triage"`) {
		t.Fatalf("GET assignment rules = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.caseAssignmentRuleItem(w, iamCtxRequest(http.MethodGet, "/api/cases/assignment-rules/soc", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"assignees":["alice","bob"]`) {
		t.Fatalf("GET soc rule = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.caseAssignmentRules(w, iamCtxRequest(http.MethodGet, "/api/cases/assignment-rules", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("GET tenant-b assignment rules = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.caseAssignmentRuleItem(w, iamCtxRequest(http.MethodGet, "/api/cases/assignment-rules/soc", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant rule = %d", w.Code)
	}

	// Round-robin auto-assignment when creating cases without an assignee.
	for i, wantAssignee := range []string{"alice", "bob", "alice"} {
		w = httptest.NewRecorder()
		api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases",
			`{"title":"Auto created","status":"new","priority":"medium","queue":"soc"}`, "op", "operator", "tenant-a"))
		if w.Code != http.StatusCreated {
			t.Fatalf("auto create %d = %d %s", i, w.Code, w.Body.String())
		}
		var saved store.SOCCase
		if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
			t.Fatal(err)
		}
		if saved.Assignee != wantAssignee {
			t.Fatalf("auto create %d assignee = %q, want %q", i, saved.Assignee, wantAssignee)
		}
		if last := st.audits[len(st.audits)-1]; last.Action != "CASE_CREATE" || !strings.Contains(last.Details, "assignment_rule=true assignee="+wantAssignee) {
			t.Fatalf("auto create audit = %+v", last)
		}
	}
	// Explicit assignee skips the rule and does not advance the cursor.
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases",
		`{"title":"Explicit","status":"new","priority":"medium","queue":"soc","assignee":"dana"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"assignee":"dana"`) {
		t.Fatalf("explicit assignee create = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; strings.Contains(last.Details, "assignment_rule") {
		t.Fatalf("explicit create should not audit assignment rule: %+v", last)
	}
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases",
		`{"title":"After explicit","status":"new","priority":"medium","queue":"soc"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"assignee":"bob"`) {
		t.Fatalf("create after explicit = %d %s (cursor should stay at bob)", w.Code, w.Body.String())
	}

	// Manual auto-assign endpoint uses and advances the queue rule.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-auto/auto-assign", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"assignee":"alice"`) {
		t.Fatalf("auto-assign endpoint = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_AUTO_ASSIGN" ||
		!strings.Contains(last.Details, "case_id=case-auto queue=soc assignee=alice") {
		t.Fatalf("auto-assign audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-no-rule/auto-assign", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no assignment rule for queue") {
		t.Fatalf("auto-assign no rule = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-closed/auto-assign", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "closed or merged") {
		t.Fatalf("auto-assign closed = %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		method, path, role, tenant string
		want                       int
	}{
		{http.MethodPost, "/api/cases/missing/auto-assign", "operator", "tenant-a", http.StatusNotFound},
		{http.MethodPost, "/api/cases/case-b/auto-assign", "operator", "tenant-a", http.StatusNotFound},
		{http.MethodPost, "/api/cases/case-auto/auto-assign", "viewer", "tenant-a", http.StatusForbidden},
		{http.MethodGet, "/api/cases/case-auto/auto-assign", "operator", "tenant-a", http.StatusMethodNotAllowed},
	} {
		w = httptest.NewRecorder()
		api.socCaseItem(w, iamCtxRequest(tc.method, tc.path, "", "u", tc.role, tc.tenant))
		if w.Code != tc.want {
			t.Fatalf("%s %s role=%s = %d %s, want %d", tc.method, tc.path, tc.role, w.Code, w.Body.String(), tc.want)
		}
	}

	// Admin deletes rule and audits; repeat is 404.
	w = httptest.NewRecorder()
	api.caseAssignmentRuleItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/assignment-rules/soc", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE soc rule = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_ASSIGNMENT_RULE_DELETE" || !strings.Contains(last.Details, "queue=soc tenant=tenant-a") {
		t.Fatalf("rule delete audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.caseAssignmentRuleItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/assignment-rules/soc", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("repeat DELETE soc rule = %d", w.Code)
	}
}
