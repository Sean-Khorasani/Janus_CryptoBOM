package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type scopedCaseMockStore struct {
	*socCaseMockStore
	departments  map[string]store.Department
	findingDepts map[string]string
	caseDepts    map[string][]string
	lastFilter   store.SOCCaseFilter
	listCalls    int
}

func newScopedCaseMockStore() *scopedCaseMockStore {
	st := &scopedCaseMockStore{
		socCaseMockStore: newSOCCaseMockStore(),
		departments: map[string]store.Department{
			"dept-root":  {DepartmentID: "dept-root", TenantID: "tenant-a", Code: "eng", Name: "Engineering"},
			"dept-child": {DepartmentID: "dept-child", TenantID: "tenant-a", ParentID: "dept-root", Code: "platform", Name: "Platform"},
			"dept-other": {DepartmentID: "dept-other", TenantID: "tenant-a", Code: "sales", Name: "Sales"},
		},
		findingDepts: map[string]string{
			"f-in": "dept-root", "f-child": "dept-child", "f-out": "dept-other",
		},
		caseDepts: map[string][]string{
			"case-in": {"dept-root"}, "case-child": {"dept-child"},
			"case-out": {"dept-other"}, "case-empty": nil,
		},
	}
	st.cases["tenant-a"] = []store.SOCCase{
		{CaseID: "case-in", TenantID: "tenant-a", Title: "In scope case", Status: "new", Priority: "high", Queue: "triage", FindingIDs: []string{"f-in"}, CreatedBy: "alice"},
		{CaseID: "case-out", TenantID: "tenant-a", Title: "Out of scope case", Status: "new", Priority: "medium", Queue: "triage", FindingIDs: []string{"f-out"}, CreatedBy: "alice"},
	}
	st.findings["tenant-a"] = map[string]bool{"f-in": true, "f-child": true, "f-out": true}
	return st
}

func (m *scopedCaseMockStore) ListDepartments(_ context.Context, tenantID string) ([]store.Department, error) {
	out := []store.Department{}
	for _, d := range m.departments {
		if d.TenantID == tenantID {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *scopedCaseMockStore) CaseInDepartmentScope(_ context.Context, tenantID, caseID string, departmentIDs []string) (bool, error) {
	if tenantID != "tenant-a" {
		return false, nil
	}
	depts := m.caseDepts[caseID]
	if len(depts) == 0 {
		return false, nil
	}
	allowed := map[string]bool{}
	for _, id := range departmentIDs {
		allowed[id] = true
	}
	for _, dept := range depts {
		if !allowed[dept] {
			return false, nil
		}
	}
	return true, nil
}

func (m *scopedCaseMockStore) FindFindingIDsOutsideDepartments(_ context.Context, tenantID string, ids, departmentIDs []string) ([]string, error) {
	if tenantID != "tenant-a" {
		return append([]string(nil), ids...), nil
	}
	allowed := map[string]bool{}
	for _, id := range departmentIDs {
		allowed[id] = true
	}
	var outside []string
	for _, id := range ids {
		dept, ok := m.findingDepts[id]
		if !ok || dept == "" || !allowed[dept] {
			outside = append(outside, id)
		}
	}
	return outside, nil
}

func (m *scopedCaseMockStore) listSOCCases(ctx context.Context, tenantID string, filter store.SOCCaseFilter, recordCall bool) ([]store.SOCCase, error) {
	if recordCall {
		m.listCalls++
		m.lastFilter = filter
	}
	if len(filter.DepartmentIDs) == 0 {
		return m.socCaseMockStore.ListSOCCases(ctx, tenantID, filter)
	}
	out := []store.SOCCase{}
	for _, c := range m.cases[tenantID] {
		if filter.Status != "" && c.Status != filter.Status {
			continue
		}
		if filter.Priority != "" && c.Priority != filter.Priority {
			continue
		}
		ok, _ := m.CaseInDepartmentScope(ctx, tenantID, c.CaseID, filter.DepartmentIDs)
		if ok {
			out = append(out, c)
		}
	}
	if filter.Offset > 0 {
		if filter.Offset >= len(out) {
			return []store.SOCCase{}, nil
		}
		out = out[filter.Offset:]
	}
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

func (m *scopedCaseMockStore) ListSOCCases(ctx context.Context, tenantID string, filter store.SOCCaseFilter) ([]store.SOCCase, error) {
	return m.listSOCCases(ctx, tenantID, filter, true)
}

func (m *scopedCaseMockStore) CountSOCCases(ctx context.Context, tenantID string, filter store.SOCCaseFilter) (int64, error) {
	filter.Limit = 0
	filter.Offset = 0
	rows, err := m.listSOCCases(ctx, tenantID, filter, false)
	if err != nil {
		return 0, err
	}
	return int64(len(rows)), nil
}

func (m *scopedCaseMockStore) ListCaseComments(_ context.Context, _, _ string) ([]store.CaseComment, error) {
	return []store.CaseComment{}, nil
}

func TestDepartmentScopedCasePermissionsAndPathGating(t *testing.T) {
	st := newPermissionGroupMockStore()
	st.departments["tenant-a|dept-root"] = &store.Department{DepartmentID: "dept-root", TenantID: "tenant-a", Code: "eng", Name: "Engineering"}
	api := &API{store: st, revoked: newRevocationCache()}
	w := httptest.NewRecorder()
	api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups",
		`{"name":"SOC Cases","department_id":"dept-root","permissions":["cases:read","cases:write","findings:read"]}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create cases-scoped group = %d %s", w.Code, w.Body.String())
	}
	for _, want := range []string{`"department_id":"dept-root"`, `"cases:read"`, `"cases:write"`, `"findings:read"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("created cases group missing %s: %s", want, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups",
		`{"name":"Bad Policy","department_id":"dept-root","permissions":["cases:read","policies:read"]}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "cases:read and cases:write") {
		t.Fatalf("bad cases scoped group = %d %s", w.Code, w.Body.String())
	}

	secret := []byte("department-case-scope-secret-0123456789")
	token, err := GenerateTokenScopedWithDepartment("case-user", "operator", "tenant-a", "group-cases", "dept-root",
		[]string{"cases:read", "cases:write"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	readOnly, err := GenerateTokenScopedWithDepartment("case-reader", "viewer", "tenant-a", "group-cases", "dept-root",
		[]string{"cases:read"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	chain := AuthMiddlewareWithTokens(secret, secret, false, nil, nil, nil)(ScopeEnforce(okHandler))
	for _, tc := range []struct {
		method, path, token string
		want                int
		text                string
	}{
		{http.MethodGet, "/api/cases", token, http.StatusOK, ""},
		{http.MethodPost, "/api/cases", token, http.StatusOK, ""},
		{http.MethodPost, "/api/cases", readOnly, http.StatusForbidden, "permission scope"},
		{http.MethodGet, "/api/cases/case-1", token, http.StatusOK, ""},
		{http.MethodPut, "/api/cases/case-1", token, http.StatusOK, ""},
		{http.MethodDelete, "/api/cases/case-1", token, http.StatusOK, ""},
		{http.MethodPost, "/api/cases/case-1/approval", token, http.StatusOK, ""},
		{http.MethodGet, "/api/cases/case-1/comments", token, http.StatusOK, ""},
		{http.MethodPost, "/api/cases/case-1/watchers", token, http.StatusOK, ""},
		{http.MethodGet, "/api/cases/case-1/tickets", token, http.StatusOK, ""},
		{http.MethodGet, "/api/cases/case-1/evidence", token, http.StatusOK, ""},
		{http.MethodGet, "/api/cases/sla-policies", token, http.StatusForbidden, "department scope"},
		{http.MethodPut, "/api/cases/sla-policies/high", token, http.StatusForbidden, "department scope"},
		{http.MethodGet, "/api/cases/approval-policy", token, http.StatusForbidden, "department scope"},
		{http.MethodGet, "/api/cases/assignment-rules", token, http.StatusForbidden, "department scope"},
		{http.MethodPut, "/api/cases/assignment-rules/soc", token, http.StatusForbidden, "department scope"},
		{http.MethodDelete, "/api/case-evidence/ev-1", token, http.StatusForbidden, "department scope"},
		{http.MethodGet, "/api/findings", token, http.StatusForbidden, "permission scope"},
		{http.MethodGet, "/api/assets", token, http.StatusForbidden, "permission scope"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		chain.ServeHTTP(w, req)
		if w.Code != tc.want || (tc.text != "" && !strings.Contains(w.Body.String(), tc.text)) {
			t.Fatalf("%s %s = %d %s, want %d containing %q", tc.method, tc.path, w.Code, w.Body.String(), tc.want, tc.text)
		}
	}
}

func TestDepartmentScopedCaseFilteringAndValidation(t *testing.T) {
	st := newScopedCaseMockStore()
	api := &API{store: st, wsHub: ws.New()}

	// List filters by resolved subtree and stale roots fail closed empty.
	req := iamCtxRequest(http.MethodGet, "/api/cases", "", "case-user", "operator", "tenant-a")
	req = withDepartmentScopeRequest(req, "dept-root", []string{"cases:read"})
	w := httptest.NewRecorder()
	api.socCases(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" ||
		!strings.Contains(w.Body.String(), "case-in") || strings.Contains(w.Body.String(), "case-out") {
		t.Fatalf("scoped case list = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	if st.listCalls != 1 || strings.Join(st.lastFilter.DepartmentIDs, ",") != "dept-child,dept-root" {
		t.Fatalf("scoped case filter = %+v calls=%d", st.lastFilter, st.listCalls)
	}
	req = iamCtxRequest(http.MethodGet, "/api/cases?priority=high", "", "case-user", "operator", "tenant-a")
	req = withDepartmentScopeRequest(req, "dept-root", []string{"cases:read"})
	w = httptest.NewRecorder()
	api.socCases(w, req)
	if w.Code != http.StatusOK || st.lastFilter.Priority != "high" || !strings.Contains(w.Body.String(), "case-in") {
		t.Fatalf("scoped case priority list = %d %s filter=%+v", w.Code, w.Body.String(), st.lastFilter)
	}
	callsBefore := st.listCalls
	req = iamCtxRequest(http.MethodGet, "/api/cases", "", "case-user", "operator", "tenant-a")
	req = withDepartmentScopeRequest(req, "dept-missing", []string{"cases:read"})
	w = httptest.NewRecorder()
	api.socCases(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || strings.TrimSpace(w.Body.String()) != "[]" || st.listCalls != callsBefore {
		t.Fatalf("stale scope case list = %d %q %s calls=%d", w.Code, w.Header().Get("X-Total-Count"), w.Body.String(), st.listCalls)
	}

	// Case detail/comments enforce data scope; out-of-scope/unknown -> 404.
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/cases/case-in", http.StatusOK},
		{"/api/cases/case-child", http.StatusNotFound},
		{"/api/cases/case-out", http.StatusNotFound},
		{"/api/cases/case-empty", http.StatusNotFound},
		{"/api/cases/missing", http.StatusNotFound},
		{"/api/cases/case-in/comments", http.StatusOK},
		{"/api/cases/case-out/comments", http.StatusNotFound},
	} {
		req = iamCtxRequest(http.MethodGet, tc.path, "", "case-user", "operator", "tenant-a")
		req = withDepartmentScopeRequest(req, "dept-root", []string{"cases:read"})
		w = httptest.NewRecorder()
		api.socCaseItem(w, req)
		if w.Code != tc.want {
			t.Fatalf("scoped GET %s = %d %s, want %d", tc.path, w.Code, w.Body.String(), tc.want)
		}
	}

	// Create requires at least one in-scope linked finding.
	for _, tc := range []struct {
		body string
		want int
		text string
	}{
		{`{"title":"No links","status":"new","priority":"medium","queue":"triage"}`, http.StatusBadRequest, "at least one linked finding"},
		{`{"title":"Out only","status":"new","priority":"medium","queue":"triage","finding_ids":["f-out"]}`, http.StatusBadRequest, "out-of-scope finding_ids"},
		{`{"title":"Unknown link","status":"new","priority":"medium","queue":"triage","finding_ids":["f-missing"]}`, http.StatusBadRequest, "unknown finding_ids"},
		{`{"title":"Scoped case","status":"new","priority":"medium","queue":"triage","finding_ids":["f-in"]}`, http.StatusCreated, "Scoped case"},
	} {
		req = iamCtxRequest(http.MethodPost, "/api/cases", tc.body, "case-user", "operator", "tenant-a")
		req = withDepartmentScopeRequest(req, "dept-root", []string{"cases:write"})
		w = httptest.NewRecorder()
		api.socCases(w, req)
		if w.Code != tc.want || (tc.text != "" && !strings.Contains(w.Body.String(), tc.text)) {
			t.Fatalf("scoped create %s = %d %s, want %d containing %q", tc.body, w.Code, w.Body.String(), tc.want, tc.text)
		}
	}

	// Update enforces existing case scope and new finding link scope.
	req = iamCtxRequest(http.MethodPut, "/api/cases/case-out",
		`{"title":"Out","status":"new","priority":"medium","queue":"triage","finding_ids":["f-out"]}`, "case-user", "operator", "tenant-a")
	req = withDepartmentScopeRequest(req, "dept-root", []string{"cases:write"})
	w = httptest.NewRecorder()
	api.socCaseItem(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("scoped update out-of-scope case = %d %s", w.Code, w.Body.String())
	}
	req = iamCtxRequest(http.MethodDelete, "/api/cases/case-out", "", "case-user", "operator", "tenant-a")
	req = withDepartmentScopeRequest(req, "dept-root", []string{"cases:write"})
	w = httptest.NewRecorder()
	api.socCaseItem(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("scoped delete out-of-scope case = %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		body string
		want int
		text string
	}{
		{`{"title":"In scope","status":"in_progress","priority":"high","queue":"triage","finding_ids":[]}`, http.StatusBadRequest, "at least one linked finding"},
		{`{"title":"In scope","status":"in_progress","priority":"high","queue":"triage","finding_ids":["f-out"]}`, http.StatusBadRequest, "out-of-scope finding_ids"},
		{`{"title":"In scope","status":"in_progress","priority":"high","queue":"triage","finding_ids":["f-in"]}`, http.StatusOK, `"title":"In scope"`},
	} {
		req = iamCtxRequest(http.MethodPut, "/api/cases/case-in", tc.body, "case-user", "operator", "tenant-a")
		req = withDepartmentScopeRequest(req, "dept-root", []string{"cases:write"})
		w = httptest.NewRecorder()
		api.socCaseItem(w, req)
		if w.Code != tc.want || (tc.text != "" && !strings.Contains(w.Body.String(), tc.text)) {
			t.Fatalf("scoped update %s = %d %s, want %d containing %q", tc.body, w.Code, w.Body.String(), tc.want, tc.text)
		}
	}
}
