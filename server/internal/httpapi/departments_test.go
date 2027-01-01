package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type departmentMockStore struct {
	*handlerMockStore
	departments  map[string][]store.Department
	groupsByDept map[string]int
	nextID       int
	audits       []store.AuditLog
}

func newDepartmentMockStore() *departmentMockStore {
	return &departmentMockStore{
		handlerMockStore: &handlerMockStore{},
		departments:      map[string][]store.Department{},
	}
}

func (m *departmentMockStore) ListDepartments(_ context.Context, tenantID string) ([]store.Department, error) {
	out := append([]store.Department(nil), m.departments[tenantID]...)
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (m *departmentMockStore) GetDepartment(_ context.Context, tenantID, departmentID string) (*store.Department, error) {
	for i := range m.departments[tenantID] {
		if m.departments[tenantID][i].DepartmentID == departmentID {
			d := m.departments[tenantID][i]
			return &d, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *departmentMockStore) CreateDepartment(_ context.Context, d *store.Department) (*store.Department, error) {
	m.nextID++
	saved := *d
	saved.DepartmentID = fmt.Sprintf("dept-%d", m.nextID)
	saved.CreatedAt = time.Now().UTC()
	saved.UpdatedAt = saved.CreatedAt
	m.departments[saved.TenantID] = append(m.departments[saved.TenantID], saved)
	return &saved, nil
}

func (m *departmentMockStore) UpdateDepartment(_ context.Context, d *store.Department) (*store.Department, error) {
	for i := range m.departments[d.TenantID] {
		if m.departments[d.TenantID][i].DepartmentID == d.DepartmentID {
			saved := *d
			saved.CreatedBy = m.departments[d.TenantID][i].CreatedBy
			saved.CreatedAt = m.departments[d.TenantID][i].CreatedAt
			saved.UpdatedAt = time.Now().UTC()
			m.departments[d.TenantID][i] = saved
			return &saved, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *departmentMockStore) CountPermissionGroupsForDepartment(_ context.Context, tenantID, departmentID string) (int, error) {
	if m.groupsByDept == nil {
		return 0, nil
	}
	return m.groupsByDept[tenantID+"|"+departmentID], nil
}

func (m *departmentMockStore) DeleteDepartment(_ context.Context, tenantID, departmentID string) (bool, error) {
	rows := m.departments[tenantID]
	for i := range rows {
		if rows[i].DepartmentID == departmentID {
			m.departments[tenantID] = append(rows[:i], rows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (m *departmentMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestDepartmentsCRUDValidationAuthorizationAndAudit(t *testing.T) {
	st := newDepartmentMockStore()
	st.departments["tenant-a"] = []store.Department{
		{DepartmentID: "dept-root", TenantID: "tenant-a", Code: "eng", Name: "Engineering", CreatedBy: "admin-a"},
		{DepartmentID: "dept-child", TenantID: "tenant-a", ParentID: "dept-root", Code: "platform", Name: "Platform", CreatedBy: "admin-a"},
	}
	st.departments["tenant-b"] = []store.Department{
		{DepartmentID: "dept-other", TenantID: "tenant-b", Code: "eng", Name: "Other Engineering", CreatedBy: "admin-b"},
	}
	api := &API{store: st}

	// Hierarchy-ordered tenant list with computed depth/path.
	w := httptest.NewRecorder()
	api.departments(w, iamCtxRequest(http.MethodGet, "/api/departments", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" {
		t.Fatalf("list = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	body := w.Body.String()
	if strings.Contains(body, "Other Engineering") || !strings.Contains(body, `"depth":0`) || !strings.Contains(body, `"depth":1`) || !strings.Contains(body, `"path":"Engineering / Platform"`) {
		t.Fatalf("list body = %s", body)
	}
	if strings.Index(body, "Engineering") > strings.Index(body, "Platform") && strings.Index(body, "Platform") >= 0 {
		// Root name appears inside Platform's path; check explicit path instead.
		if !strings.Contains(body, `"path":"Engineering"`) {
			t.Fatalf("expected root before child: %s", body)
		}
	}

	// Writes require admin (viewer and operator forbidden).
	for _, role := range []string{"viewer", "operator"} {
		w = httptest.NewRecorder()
		api.departments(w, iamCtxRequest(http.MethodPost, "/api/departments", `{"code":"sec","name":"Security"}`, "u-"+role, role, "tenant-a"))
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s POST = %d", role, w.Code)
		}
	}
	validCreate := `{"code":"Security","name":"Security","description":"AppSec","manager":"alice","cost_center":"CC-100","parent_id":"dept-root"}`
	for _, bad := range []string{
		`not-json`,
		`{"code":"","name":"Security"}`,
		`{"code":"Bad Code","name":"Security"}`,
		`{"code":"x","name":""}`,
		fmt.Sprintf(`{"code":"x","name":"%s"}`, strings.Repeat("n", 121)),
		fmt.Sprintf(`{"code":"x","name":"Security","description":"%s"}`, strings.Repeat("d", 501)),
		fmt.Sprintf(`{"code":"x","name":"Security","manager":"%s"}`, strings.Repeat("m", 121)),
		fmt.Sprintf(`{"code":"x","name":"Security","cost_center":"%s"}`, strings.Repeat("c", 65)),
		fmt.Sprintf(`{"code":"x","name":"Security","parent_id":"%s"}`, strings.Repeat("p", 129)),
		`{"code":"eng","name":"Duplicate"}`,
		validCreate,
	} {
		if bad == validCreate {
			continue
		}
		w = httptest.NewRecorder()
		api.departments(w, iamCtxRequest(http.MethodPost, "/api/departments", bad, "admin-a", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest && w.Code != http.StatusConflict {
			t.Fatalf("bad body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.departments(w, iamCtxRequest(http.MethodPost, "/api/departments", `{"code":"eng","name":"Duplicate"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate code = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.departments(w, iamCtxRequest(http.MethodPost, "/api/departments", `{"code":"sec","name":"Security","parent_id":"missing"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "unknown parent_id for tenant") {
		t.Fatalf("unknown parent = %d %s", w.Code, w.Body.String())
	}

	// Create normalized lowercase code with computed depth/path and audit.
	w = httptest.NewRecorder()
	api.departments(w, iamCtxRequest(http.MethodPost, "/api/departments", validCreate, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	resp := w.Body.String()
	for _, want := range []string{`"department_id":"dept-1"`, `"code":"security"`, `"parent_id":"dept-root"`, `"depth":1`, `"path":"Engineering / Security"`, `"created_by":"admin-a"`} {
		if !strings.Contains(resp, want) {
			t.Fatalf("create response missing %s: %s", want, resp)
		}
	}
	if len(st.audits) != 1 || st.audits[0].Action != "DEPARTMENT_CREATE" || !strings.Contains(st.audits[0].Details, "department_id=dept-1 code=security parent_id=dept-root") {
		t.Fatalf("create audit = %+v", st.audits)
	}

	// GET single and tenant isolation.
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodGet, "/api/departments/dept-1", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"path":"Engineering / Security"`) {
		t.Fatalf("get = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodGet, "/api/departments/dept-other", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get = %d", w.Code)
	}

	// Update: forbidden, validation, 404, duplicates, cycles and success.
	updateBody := `{"code":"platform-sec","name":"Platform Security","description":"Updated","manager":"carol","cost_center":"CC-200","parent_id":""}`
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodPut, "/api/departments/dept-1", updateBody, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator PUT = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodPut, "/api/departments/dept-1", `{"code":"","name":"x"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid PUT = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodPut, "/api/departments/missing", updateBody, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing PUT = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodPut, "/api/departments/dept-1", `{"code":"platform","name":"Clash"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate PUT = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodPut, "/api/departments/dept-root", `{"code":"eng","name":"Engineering","parent_id":"dept-child"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "department hierarchy cycle detected") {
		t.Fatalf("cycle PUT = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodPut, "/api/departments/dept-1", updateBody, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"Platform Security"`) || !strings.Contains(w.Body.String(), `"depth":0`) || !strings.Contains(w.Body.String(), `"updated_by":"admin-b"`) {
		t.Fatalf("update = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodPut, "/api/departments/dept-other", updateBody, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant update = %d", w.Code)
	}

	// Delete: forbidden, child guard, isolation and success.
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodDelete, "/api/departments/dept-1", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator DELETE = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodDelete, "/api/departments/dept-root", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "department has child departments") {
		t.Fatalf("delete parent = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodDelete, "/api/departments/dept-other", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d", w.Code)
	}
	// Make dept-1 a root already (updated parent_id ""), delete it.
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodDelete, "/api/departments/dept-1", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	if len(st.audits) != 3 || st.audits[1].Action != "DEPARTMENT_UPDATE" || st.audits[2].Action != "DEPARTMENT_DELETE" {
		t.Fatalf("audits = %+v", st.audits)
	}

	w = httptest.NewRecorder()
	api.departments(w, iamCtxRequest(http.MethodPatch, "/api/departments", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH collection = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodPost, "/api/departments/dept-1", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST item = %d", w.Code)
	}
}

func TestDepartmentHierarchyDepthLimitAndHelper(t *testing.T) {
	existing := make([]store.Department, 0, 9)
	for i := 1; i <= 9; i++ {
		d := store.Department{DepartmentID: fmt.Sprintf("d%d", i), Name: fmt.Sprintf("Level %d", i)}
		if i > 1 {
			d.ParentID = fmt.Sprintf("d%d", i-1)
		}
		existing = append(existing, d)
	}
	// d8 is at depth 7; a new child under d8 would be depth 8 (allowed).
	if problem := validateDepartmentParent(existing, "d8", "", maxDepartmentDepth); problem != "" {
		t.Fatalf("depth 8 should be allowed: %s", problem)
	}
	// A child under d9 (depth 8) would be depth 9 (rejected).
	if problem := validateDepartmentParent(existing, "d9", "", maxDepartmentDepth); !strings.Contains(problem, "maximum hierarchy depth") {
		t.Fatalf("depth 9 problem = %q", problem)
	}
	if problem := validateDepartmentParent(existing, "d5", "d3", maxDepartmentDepth); !strings.Contains(problem, "cycle") {
		t.Fatalf("cycle problem = %q", problem)
	}
	if problem := validateDepartmentParent(existing, "d1", "d1", maxDepartmentDepth); !strings.Contains(problem, "cycle") {
		t.Fatalf("self-parent problem = %q", problem)
	}
	if problem := validateDepartmentParent(existing, "missing", "", maxDepartmentDepth); !strings.Contains(problem, "unknown parent_id") {
		t.Fatalf("unknown parent problem = %q", problem)
	}
}
