package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type scopedFindingMockStore struct {
	*handlerMockStore
	departments    map[string]store.Department
	findingTenants map[string]string
	findingDepts   map[string]string
	lastParams     store.QueryParams
	listCalls      int
	updated        []string
	audits         []store.AuditLog
}

func newScopedFindingMockStore() *scopedFindingMockStore {
	return &scopedFindingMockStore{
		handlerMockStore: &handlerMockStore{},
		departments: map[string]store.Department{
			"dept-root":  {DepartmentID: "dept-root", TenantID: "tenant-a", Code: "eng", Name: "Engineering"},
			"dept-child": {DepartmentID: "dept-child", TenantID: "tenant-a", ParentID: "dept-root", Code: "platform", Name: "Platform"},
			"dept-other": {DepartmentID: "dept-other", TenantID: "tenant-a", Code: "sales", Name: "Sales"},
		},
		findingTenants: map[string]string{
			"f-root": "tenant-a", "f-child": "tenant-a", "f-other": "tenant-a", "f-unassigned": "tenant-a", "f-cross": "tenant-b",
		},
		findingDepts: map[string]string{
			"f-root": "dept-root", "f-child": "dept-child", "f-other": "dept-other", "f-unassigned": "", "f-cross": "dept-root",
		},
	}
}

func (m *scopedFindingMockStore) ListDepartments(_ context.Context, tenantID string) ([]store.Department, error) {
	out := []store.Department{}
	for _, d := range m.departments {
		if d.TenantID == tenantID {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *scopedFindingMockStore) FindingTenant(_ context.Context, findingID string) (string, error) {
	if tenant, ok := m.findingTenants[findingID]; ok {
		return tenant, nil
	}
	return "", fmt.Errorf("finding not found")
}

func (m *scopedFindingMockStore) FindingDepartmentID(_ context.Context, findingID string) (string, error) {
	if dept, ok := m.findingDepts[findingID]; ok {
		return dept, nil
	}
	return "", fmt.Errorf("finding not found")
}

func (m *scopedFindingMockStore) FindingsPaginated(_ context.Context, params store.QueryParams) ([]store.Finding, int64, error) {
	m.listCalls++
	m.lastParams = params
	return []store.Finding{{FindingID: "f-root", HostUUID: "host-root", Title: "Scoped finding"}}, 1, nil
}

func (m *scopedFindingMockStore) UpdateFindingStatus(_ context.Context, findingID, status, updatedBy string) error {
	m.updated = append(m.updated, findingID+":"+status)
	return nil
}

func (m *scopedFindingMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestDepartmentScopedFindingPermissionsValidation(t *testing.T) {
	st := newPermissionGroupMockStore()
	st.departments["tenant-a|dept-root"] = &store.Department{DepartmentID: "dept-root", TenantID: "tenant-a", Code: "eng", Name: "Engineering"}
	api := &API{store: st, revoked: newRevocationCache()}
	w := httptest.NewRecorder()
	api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups",
		`{"name":"Engineering Findings","department_id":"dept-root","permissions":["findings:read","findings:write","inventory:read"]}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create findings-scoped group = %d %s", w.Code, w.Body.String())
	}
	for _, want := range []string{`"department_id":"dept-root"`, `"findings:read"`, `"findings:write"`, `"inventory:read"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("created findings group missing %s: %s", want, w.Body.String())
		}
	}
	if last := st.audit[len(st.audit)-1]; last.Action != "IAM_PERMISSION_GROUP_CREATE" || !strings.Contains(last.Details, "department_id=dept-root") {
		t.Fatalf("findings group audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups",
		`{"name":"Bad Cases","department_id":"dept-root","permissions":["findings:read","cases:read"]}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "findings:read and findings:write") {
		t.Fatalf("bad cases scoped group = %d %s", w.Code, w.Body.String())
	}
}

func TestDepartmentScopedFindingScopeEnforcementAndData(t *testing.T) {
	// Path gating with a findings-enabled department-scoped JWT.
	secret := []byte("department-finding-scope-secret-0123456789")
	token, err := GenerateTokenScopedWithDepartment("fin-user", "operator", "tenant-a", "group-fin", "dept-root",
		[]string{"findings:read", "findings:write"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	readOnly, err := GenerateTokenScopedWithDepartment("fin-reader", "viewer", "tenant-a", "group-fin", "dept-root",
		[]string{"findings:read"}, secret)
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
		{http.MethodGet, "/api/findings", token, http.StatusOK, ""},
		{http.MethodGet, "/api/findings/f1/timeline", token, http.StatusOK, ""},
		{http.MethodGet, "/api/findings/f1/comments", token, http.StatusOK, ""},
		{http.MethodPost, "/api/findings/f1/comments", token, http.StatusOK, ""},
		{http.MethodGet, "/api/findings/f1/assign", token, http.StatusOK, ""},
		{http.MethodPost, "/api/findings/f1/assign", token, http.StatusOK, ""},
		{http.MethodPut, "/api/findings/f1/status", token, http.StatusOK, ""},
		{http.MethodPut, "/api/findings/f1/status", readOnly, http.StatusForbidden, "permission scope"},
		{http.MethodPost, "/api/findings/bulk-update", token, http.StatusForbidden, "department scope"},
		{http.MethodGet, "/api/findings/views", token, http.StatusForbidden, "department scope"},
		{http.MethodGet, "/api/finding-baselines", token, http.StatusForbidden, "department scope"},
		{http.MethodGet, "/api/overview", token, http.StatusForbidden, "department scope"},
		{http.MethodGet, "/api/analytics/snapshot", token, http.StatusForbidden, "department scope"},
		{http.MethodGet, "/api/search?q=rsa", token, http.StatusForbidden, "department scope"},
		{http.MethodGet, "/api/hosts/h1/findings", token, http.StatusForbidden, "department scope"},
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

	// List filtering resolves the department subtree and fails closed on stale roots.
	st := newScopedFindingMockStore()
	api := &API{store: st, wsHub: ws.New()}
	req := iamCtxRequest(http.MethodGet, "/api/findings", "", "fin-user", "operator", "tenant-a")
	req = withDepartmentScopeRequest(req, "dept-root", []string{"findings:read"})
	w := httptest.NewRecorder()
	api.findings(w, req)
	if w.Code != http.StatusOK || st.listCalls != 1 || w.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("scoped findings list = %d %q calls=%d %s", w.Code, w.Header().Get("X-Total-Count"), st.listCalls, w.Body.String())
	}
	if strings.Join(st.lastParams.DepartmentIDs, ",") != "dept-child,dept-root" || st.lastParams.TenantID != "tenant-a" {
		t.Fatalf("scoped findings params = %+v", st.lastParams)
	}
	req = iamCtxRequest(http.MethodGet, "/api/findings", "", "fin-user", "operator", "tenant-a")
	req = withDepartmentScopeRequest(req, "dept-missing", []string{"findings:read"})
	w = httptest.NewRecorder()
	api.findings(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || strings.TrimSpace(w.Body.String()) != "[]" || st.listCalls != 1 {
		t.Fatalf("stale scope findings list = %d %q calls=%d %s", w.Code, w.Header().Get("X-Total-Count"), st.listCalls, w.Body.String())
	}

	// Finding mutation requires an in-scope department and tenant; out-of-scope is 404.
	for _, tc := range []struct {
		findingID string
		want      int
	}{
		{"f-root", http.StatusOK},
		{"f-child", http.StatusOK},
		{"f-other", http.StatusNotFound},
		{"f-unassigned", http.StatusNotFound},
		{"f-cross", http.StatusNotFound},
	} {
		st.updated = nil
		st.audits = nil
		req = iamCtxRequest(http.MethodPut, "/api/findings/"+tc.findingID+"/status", `{"status":"remediated"}`, "fin-user", "operator", "tenant-a")
		req = withDepartmentScopeRequest(req, "dept-root", []string{"findings:write"})
		w = httptest.NewRecorder()
		api.findingsDispatch(w, req)
		if w.Code != tc.want {
			t.Fatalf("scoped status %s = %d %s, want %d", tc.findingID, w.Code, w.Body.String(), tc.want)
		}
		if tc.want == http.StatusOK {
			if len(st.updated) != 1 || st.updated[0] != tc.findingID+":remediated" {
				t.Fatalf("scoped status updates = %v", st.updated)
			}
			if len(st.audits) != 1 || st.audits[0].Action != "FINDING_STATUS_UPDATE" {
				t.Fatalf("scoped status audits = %+v", st.audits)
			}
		} else if len(st.updated) != 0 {
			t.Fatalf("out-of-scope finding should not update: %v", st.updated)
		}
	}
}
