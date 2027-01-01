package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestCaseApprovalPolicyAndChainWorkflow(t *testing.T) {
	st := newSOCCaseMockStore()
	st.cases["tenant-a"] = []store.SOCCase{
		{CaseID: "case-chain", TenantID: "tenant-a", Title: "Chain case", Status: "pending_approval", Priority: "high", Queue: "incident", FindingIDs: []string{}, CreatedBy: "alice"},
		{CaseID: "case-reject", TenantID: "tenant-a", Title: "Reject chain", Status: "pending_approval", Priority: "medium", Queue: "triage", FindingIDs: []string{}, CreatedBy: "alice"},
		{CaseID: "case-reset", TenantID: "tenant-a", Title: "Reset chain", Status: "pending_approval", Priority: "medium", Queue: "triage", FindingIDs: []string{}, CreatedBy: "alice"},
		{CaseID: "case-default", TenantID: "tenant-a", Title: "Default chain", Status: "pending_approval", Priority: "low", Queue: "triage", FindingIDs: []string{}, CreatedBy: "alice"},
		{CaseID: "case-own", TenantID: "tenant-a", Title: "Own case", Status: "pending_approval", Priority: "high", Queue: "triage", FindingIDs: []string{}, CreatedBy: "admin-b"},
	}
	api := &API{store: st, revoked: newRevocationCache()}

	// Default GET and collection method gate.
	w := httptest.NewRecorder()
	api.caseApprovalPolicy(w, iamCtxRequest(http.MethodGet, "/api/cases/approval-policy", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("GET default approval policy = %d %s", w.Code, w.Body.String())
	}
	var view caseApprovalPolicyView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.RequiredApprovals != 1 || view.Configured {
		t.Fatalf("default approval policy view = %+v", view)
	}
	w = httptest.NewRecorder()
	api.caseApprovalPolicy(w, iamCtxRequest(http.MethodPost, "/api/cases/approval-policy", "{}", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST approval policy = %d", w.Code)
	}
	// Non-admin writes forbidden and validation matrix.
	w = httptest.NewRecorder()
	api.caseApprovalPolicy(w, iamCtxRequest(http.MethodPut, "/api/cases/approval-policy", `{"required_approvals":2}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator PUT approval policy = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.caseApprovalPolicy(w, iamCtxRequest(http.MethodDelete, "/api/cases/approval-policy", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator DELETE approval policy = %d", w.Code)
	}
	for _, tc := range []struct {
		method, body string
		want         int
	}{
		{http.MethodPut, "not-json", http.StatusBadRequest},
		{http.MethodPut, `{"required_approvals":0}`, http.StatusBadRequest},
		{http.MethodPut, `{"required_approvals":6}`, http.StatusBadRequest},
		{http.MethodDelete, "", http.StatusNotFound},
	} {
		w = httptest.NewRecorder()
		api.caseApprovalPolicy(w, iamCtxRequest(tc.method, "/api/cases/approval-policy", tc.body, "root", "admin", "tenant-a"))
		if w.Code != tc.want {
			t.Fatalf("%s approval policy body=%q = %d %s, want %d", tc.method, tc.body, w.Code, w.Body.String(), tc.want)
		}
	}

	// Configure a two-approval chain and audit it; tenant-b remains on baseline.
	w = httptest.NewRecorder()
	api.caseApprovalPolicy(w, iamCtxRequest(http.MethodPut, "/api/cases/approval-policy", `{"required_approvals":2}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT approval policy = %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.RequiredApprovals != 2 || !view.Configured || view.UpdatedBy != "root" || view.UpdatedAt == nil {
		t.Fatalf("saved approval policy view = %+v", view)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "CASE_APPROVAL_POLICY_UPDATE" ||
		!strings.Contains(st.audits[0].Details, "required_approvals=2 tenant=tenant-a") {
		t.Fatalf("approval policy audit = %+v", st.audits)
	}
	w = httptest.NewRecorder()
	api.caseApprovalPolicy(w, iamCtxRequest(http.MethodGet, "/api/cases/approval-policy", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"required_approvals":1`) || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("cross-tenant approval policy = %d %s", w.Code, w.Body.String())
	}

	// First distinct approval keeps the case pending and records progress.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-chain/approval", `{"decision":"approve","note":"first vote"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("first chain approval = %d %s", w.Code, w.Body.String())
	}
	var saved store.SOCCase
	saved = store.SOCCase{}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Status != "pending_approval" || saved.ApprovalDecision != "" || saved.ApprovalBy != "" ||
		saved.ApprovalCount != 1 || saved.ApprovalRequired != 2 || len(saved.Approvals) != 1 ||
		saved.Approvals[0].Approver != "admin-b" || saved.Approvals[0].Decision != "approve" {
		t.Fatalf("partial approval case = %+v", saved)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_APPROVE" ||
		!strings.Contains(last.Details, "approval_count=1 approval_required=2") ||
		!strings.Contains(last.Details, "status=pending_approval") {
		t.Fatalf("partial approval audit = %+v", last)
	}
	// Same approver cannot vote twice.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-chain/approval", `{"decision":"approve"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "approver has already voted on this case") {
		t.Fatalf("duplicate approver = %d %s", w.Code, w.Body.String())
	}
	// Creator cannot approve even as admin.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-own/approval", `{"decision":"approve"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "approver must differ from case creator") {
		t.Fatalf("creator approval = %d %s", w.Code, w.Body.String())
	}
	// Second distinct approval resolves the case.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-chain/approval", `{"decision":"approve","note":"second vote"}`, "admin-c", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("second chain approval = %d %s", w.Code, w.Body.String())
	}
	saved = store.SOCCase{}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Status != "resolved" || saved.ApprovalDecision != "approved" || saved.ApprovalBy != "admin-c" ||
		saved.ApprovalAt == nil || saved.ApprovalCount != 2 || saved.ApprovalRequired != 2 || len(saved.Approvals) != 2 {
		t.Fatalf("completed chain case = %+v", saved)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_APPROVE" ||
		!strings.Contains(last.Details, "approval_count=2 approval_required=2") ||
		!strings.Contains(last.Details, "status=resolved") {
		t.Fatalf("completed approval audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-chain/approval", `{"decision":"approve"}`, "admin-d", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "case must be pending_approval") {
		t.Fatalf("decision after resolve = %d %s", w.Code, w.Body.String())
	}

	// Rejection is immediate even after a partial approval.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-reject/approval", `{"decision":"approve"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"pending_approval"`) {
		t.Fatalf("partial before reject = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-reject/approval", `{"decision":"reject","note":"needs evidence"}`, "admin-c", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("chain reject = %d %s", w.Code, w.Body.String())
	}
	saved = store.SOCCase{}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Status != "in_progress" || saved.ApprovalDecision != "rejected" || saved.ApprovalBy != "admin-c" ||
		saved.ApprovalCount != 2 || len(saved.Approvals) != 2 {
		t.Fatalf("rejected chain case = %+v", saved)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_REJECT" ||
		!strings.Contains(last.Details, "decision=rejected status=in_progress") {
		t.Fatalf("reject audit = %+v", last)
	}

	// Re-entering pending_approval clears prior votes and decision fields.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-reset/approval", `{"decision":"approve"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("partial before reset = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	updateBody := `{"title":"Reset chain","status":"pending_approval","priority":"medium","queue":"triage"}`
	api.socCaseItem(w, iamCtxRequest(http.MethodPut, "/api/cases/case-reset", updateBody, "op", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("reset pending case = %d %s", w.Code, w.Body.String())
	}
	saved = store.SOCCase{}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Status != "pending_approval" || saved.ApprovalCount != 0 || saved.ApprovalRequired != 2 ||
		saved.ApprovalDecision != "" || saved.ApprovalBy != "" || len(saved.Approvals) != 0 {
		t.Fatalf("reset pending case = %+v", saved)
	}
	// Previous approver may vote again on the fresh chain.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-reset/approval", `{"decision":"approve"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"pending_approval"`) {
		t.Fatalf("revote after reset = %d %s", w.Code, w.Body.String())
	}

	// Delete override restores single-approval default and audits.
	w = httptest.NewRecorder()
	api.caseApprovalPolicy(w, iamCtxRequest(http.MethodDelete, "/api/cases/approval-policy", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE approval policy = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_APPROVAL_POLICY_DELETE" {
		t.Fatalf("delete approval policy audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.caseApprovalPolicy(w, iamCtxRequest(http.MethodDelete, "/api/cases/approval-policy", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second DELETE approval policy = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-default/approval", `{"decision":"approve"}`, "admin-d", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("default approval = %d %s", w.Code, w.Body.String())
	}
	saved = store.SOCCase{}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Status != "resolved" || saved.ApprovalDecision != "approved" || saved.ApprovalRequired != 1 || saved.ApprovalCount != 1 {
		t.Fatalf("default-chain case = %+v", saved)
	}
}
