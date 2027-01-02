package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func withDepartmentScopeRequest(req *http.Request, departmentID string, permissions []string) *http.Request {
	ctx := WithScopedPermissions(req.Context(), permissions)
	if departmentID != "" {
		ctx = WithDepartmentScope(ctx, departmentID)
	}
	return req.WithContext(ctx)
}

func TestPermissionGroupDepartmentValidationAndTokenScope(t *testing.T) {
	st := newPermissionGroupMockStore()
	st.departments["tenant-a|dept-root"] = &store.Department{DepartmentID: "dept-root", TenantID: "tenant-a", Code: "eng", Name: "Engineering"}
	st.departments["tenant-a|dept-child"] = &store.Department{DepartmentID: "dept-child", TenantID: "tenant-a", ParentID: "dept-root", Code: "platform", Name: "Platform"}
	st.departments["tenant-a|dept-other"] = &store.Department{DepartmentID: "dept-other", TenantID: "tenant-a", Code: "sales", Name: "Sales"}
	st.departments["tenant-b|dept-b"] = &store.Department{DepartmentID: "dept-b", TenantID: "tenant-b", Code: "eng", Name: "Other Engineering"}
	api := &API{store: st, revoked: newRevocationCache()}

	// Create a department-scoped inventory permission group.
	w := httptest.NewRecorder()
	api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups",
		`{"name":"Inventory Platform","description":"Platform inventory only","department_id":"dept-child","permissions":["inventory:read","inventory:write"]}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create department-scoped group = %d %s", w.Code, w.Body.String())
	}
	var group store.PermissionGroup
	if err := json.Unmarshal(w.Body.Bytes(), &group); err != nil {
		t.Fatal(err)
	}
	if group.DepartmentID != "dept-child" || strings.Join(group.Permissions, ",") != "inventory:read,inventory:write" {
		t.Fatalf("created group = %+v", group)
	}
	if last := st.audit[len(st.audit)-1]; last.Action != "IAM_PERMISSION_GROUP_CREATE" || !strings.Contains(last.Details, "department_id=dept-child") {
		t.Fatalf("create group audit = %+v", last)
	}
	// Validation: unsupported permission for department scope, unknown department, cross-tenant department.
	for _, tc := range []struct {
		body string
		want string
	}{
		{`{"name":"Bad Perm","department_id":"dept-root","permissions":["policies:read"]}`, "only support inventory:read, inventory:write, findings:read, findings:write, cases:read and cases:write"},
		{`{"name":"Missing Dept","department_id":"dept-missing","permissions":["inventory:read"]}`, "unknown department_id"},
		{`{"name":"Cross Tenant","department_id":"dept-b","permissions":["inventory:read"]}`, "unknown department_id"},
	} {
		w = httptest.NewRecorder()
		api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups", tc.body, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("bad department group %s = %d %s", tc.body, w.Code, w.Body.String())
		}
	}
	// Unscoped groups still accept any valid permission.
	w = httptest.NewRecorder()
	api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups",
		`{"name":"Tenant Wide","permissions":["cases:read"]}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"name":"Tenant Wide"`) {
		t.Fatalf("create unscoped group = %d %s", w.Code, w.Body.String())
	}
	// Update scoped group to a different department/permission.
	w = httptest.NewRecorder()
	api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodPut, "/api/admin/permission-groups/"+group.GroupID,
		`{"name":"Inventory Platform","description":"Root inventory only","department_id":"dept-root","permissions":["inventory:read"]}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"department_id":"dept-root"`) ||
		!strings.Contains(w.Body.String(), `"permissions":["inventory:read"]`) {
		t.Fatalf("update department-scoped group = %d %s", w.Code, w.Body.String())
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "IAM_PERMISSION_GROUP_UPDATE" || !strings.Contains(lastAudit.Details, "department_id=dept-root") {
		t.Fatalf("update group audit = %+v", lastAudit)
	}
	w = httptest.NewRecorder()
	api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodPut, "/api/admin/permission-groups/"+group.GroupID,
		`{"name":"Inventory Platform","department_id":"dept-root","permissions":["inventory:read","policies:read"]}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "only support inventory:read, inventory:write, findings:read, findings:write, cases:read and cases:write") {
		t.Fatalf("bad scoped update = %d %s", w.Code, w.Body.String())
	}

	// JWT carries the department scope and enforces allowed inventory paths.
	secret := []byte("department-scope-jwt-secret-0123456789")
	token, err := GenerateTokenScopedWithDepartment("inv-user", "operator", "tenant-a", group.GroupID, "dept-root", []string{"inventory:read"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := VerifyTokenPayload(token, secret)
	if err != nil || payload.Department != "dept-root" || payload.PermissionGroup != group.GroupID {
		t.Fatalf("scoped jwt payload = %+v err=%v", payload, err)
	}
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	chain := AuthMiddlewareWithTokens(secret, secret, false, nil, nil, nil)(ScopeEnforce(okHandler))
	for _, tc := range []struct {
		method, path string
		want         int
		text         string
	}{
		{http.MethodGet, "/api/assets", http.StatusOK, ""},
		{http.MethodGet, "/api/components", http.StatusOK, ""},
		{http.MethodGet, "/api/assets/metadata", http.StatusOK, ""},
		{http.MethodGet, "/api/assets/registry/export", http.StatusOK, ""},
		{http.MethodGet, "/api/migrations", http.StatusForbidden, "department scope does not cover"},
		{http.MethodGet, "/api/imports", http.StatusForbidden, "department scope does not cover"},
		{http.MethodPost, "/api/assets/registry/import", http.StatusForbidden, "permission scope"},
		{http.MethodGet, "/api/findings", http.StatusForbidden, "permission scope"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		chain.ServeHTTP(w, req)
		if w.Code != tc.want || (tc.text != "" && !strings.Contains(w.Body.String(), tc.text)) {
			t.Fatalf("dept-scoped jwt %s %s = %d %s, want %d containing %q", tc.method, tc.path, w.Code, w.Body.String(), tc.want, tc.text)
		}
	}
	writeToken, err := GenerateTokenScopedWithDepartment("inv-user", "operator", "tenant-a", group.GroupID, "dept-root", []string{"inventory:write"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/assets/registry/import", nil)
	req.Header.Set("Authorization", "Bearer "+writeToken)
	w = httptest.NewRecorder()
	chain.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("dept-scoped write token import = %d %s", w.Code, w.Body.String())
	}

	// API tokens bound to the group resolve department scope live.
	raw := "jn_" + strings.Repeat("de", 32)
	groupID := group.GroupID
	if err := st.CreateAPIToken(t.Context(), &store.APIToken{
		TokenID: "tok-dept", Name: "dept-ci", Prefix: raw[:12], TokenHash: tokenHash(raw),
		Role: "viewer", TenantID: "tenant-a", PermissionGroupID: &groupID,
	}); err != nil {
		t.Fatal(err)
	}
	actor, role, tenant, dept, perms, scoped, _, _, ok := api.verifyAPIToken(t.Context(), raw)
	if !ok || !scoped || actor != "api-token:dept-ci" || role != "viewer" || tenant != "tenant-a" ||
		dept != "dept-root" || strings.Join(perms, ",") != "inventory:read" {
		t.Fatalf("verify dept-scoped API token = %q %q %q %q %v scoped=%v ok=%v", actor, role, tenant, dept, perms, scoped, ok)
	}
	tokenChain := AuthMiddlewareWithTokens(secret, secret, false, nil, nil, api.verifyAPIToken)(ScopeEnforce(okHandler))
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/api/assets", http.StatusOK},
		{http.MethodGet, "/api/assets/metadata", http.StatusOK},
		{http.MethodGet, "/api/migrations", http.StatusForbidden},
		{http.MethodGet, "/api/cases", http.StatusForbidden},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		w := httptest.NewRecorder()
		tokenChain.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatalf("dept-scoped API token %s %s = %d %s, want %d", tc.method, tc.path, w.Code, w.Body.String(), tc.want)
		}
	}
	// Clearing department scope in the group broadens the live API token resolution.
	updated, err := st.UpdatePermissionGroup(t.Context(), &store.PermissionGroup{
		GroupID: group.GroupID, TenantID: "tenant-a", Name: "Inventory Platform",
		Permissions: []string{"inventory:read"},
	})
	if err != nil || updated.DepartmentID != "" {
		t.Fatalf("clear group department = %+v err=%v", updated, err)
	}
	_, _, _, dept, _, _, _, _, ok = api.verifyAPIToken(t.Context(), raw)
	if !ok || dept != "" {
		t.Fatalf("cleared group API token dept=%q ok=%v", dept, ok)
	}
}

func TestAssetMetadataDepartmentScopeEnforcement(t *testing.T) {
	st := newAssetMetadataMockStore()
	st.deptList["tenant-a"] = []store.Department{
		{DepartmentID: "dept-root", TenantID: "tenant-a", Code: "eng", Name: "Engineering"},
		{DepartmentID: "dept-child", TenantID: "tenant-a", ParentID: "dept-root", Code: "platform", Name: "Platform"},
		{DepartmentID: "dept-other", TenantID: "tenant-a", Code: "sales", Name: "Sales"},
	}
	for _, id := range []string{"dept-root", "dept-child", "dept-other"} {
		st.departments[id] = "tenant-a"
	}
	for host, dept := range map[string]string{
		"host-root": "dept-root", "host-child": "dept-child",
		"host-other": "dept-other", "host-unassigned": "",
	} {
		st.hostTenants[host] = "tenant-a"
		meta := store.DefaultAssetMetadata(host)
		meta.Hostname = host
		meta.Owner = "owner-" + host
		meta.DepartmentID = dept
		st.meta[host] = meta
	}
	st.hostTenants["host-b"] = "tenant-b"
	metaB := store.DefaultAssetMetadata("host-b")
	metaB.Hostname = "host-b"
	metaB.DepartmentID = "dept-b"
	st.meta["host-b"] = metaB
	st.appendHistory("host-child", "updated", "admin", st.meta["host-child"])

	api := &API{store: st, revoked: newRevocationCache()}
	allPerms := []string{"inventory:read", "inventory:write"}

	listHosts := func(dept string, req *http.Request) []string {
		w := httptest.NewRecorder()
		api.assetMetadataList(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("list metadata dept=%q = %d %s", dept, w.Code, w.Body.String())
		}
		var rows []store.AssetMetadata
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		hosts := make([]string, 0, len(rows))
		for _, row := range rows {
			hosts = append(hosts, row.HostUUID)
		}
		return hosts
	}
	hosts := listHosts("dept-root", withDepartmentScopeRequest(iamCtxRequest(http.MethodGet, "/api/assets/metadata", "", "op", "operator", "tenant-a"), "dept-root", allPerms))
	if len(hosts) != 2 || !containsString(hosts, "host-root") || !containsString(hosts, "host-child") {
		t.Fatalf("dept-root metadata list = %v", hosts)
	}
	hosts = listHosts("dept-child", withDepartmentScopeRequest(iamCtxRequest(http.MethodGet, "/api/assets/metadata", "", "op", "operator", "tenant-a"), "dept-child", allPerms))
	if len(hosts) != 1 || hosts[0] != "host-child" {
		t.Fatalf("dept-child metadata list = %v", hosts)
	}
	hosts = listHosts("dept-missing", withDepartmentScopeRequest(iamCtxRequest(http.MethodGet, "/api/assets/metadata", "", "op", "operator", "tenant-a"), "dept-missing", allPerms))
	if len(hosts) != 0 {
		t.Fatalf("stale department scope metadata list = %v", hosts)
	}
	hosts = listHosts("unscoped", withDepartmentScopeRequest(iamCtxRequest(http.MethodGet, "/api/assets/metadata", "", "op", "operator", "tenant-a"), "", allPerms))
	if len(hosts) != 4 || containsString(hosts, "host-b") || !containsString(hosts, "host-unassigned") {
		t.Fatalf("unscoped metadata list = %v", hosts)
	}

	// Item GET/history hide assets outside scope and fail closed for stale roots.
	for _, tc := range []struct {
		host, dept string
		want       int
	}{
		{"host-child", "dept-root", http.StatusOK},
		{"host-root", "dept-root", http.StatusOK},
		{"host-other", "dept-root", http.StatusNotFound},
		{"host-unassigned", "dept-root", http.StatusNotFound},
		{"host-child", "dept-child", http.StatusOK},
		{"host-root", "dept-child", http.StatusNotFound},
		{"host-child", "dept-missing", http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		api.assetMetadataItem(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodGet, "/api/assets/metadata/"+tc.host, "", "op", "operator", "tenant-a"), tc.dept, allPerms))
		if w.Code != tc.want {
			t.Fatalf("GET metadata %s as %s = %d %s, want %d", tc.host, tc.dept, w.Code, w.Body.String(), tc.want)
		}
	}
	w := httptest.NewRecorder()
	api.assetMetadataItem(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodGet, "/api/assets/metadata/host-child/history", "", "op", "operator", "tenant-a"), "dept-root", allPerms))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"host_uuid":"host-child"`) {
		t.Fatalf("GET child history as root = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.assetMetadataItem(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodGet, "/api/assets/metadata/host-other/history", "", "op", "operator", "tenant-a"), "dept-root", allPerms))
	if w.Code != http.StatusNotFound {
		t.Fatalf("GET other history as root = %d %s", w.Code, w.Body.String())
	}

	// PUT stays inside scope and rejects moving assets outside the subtree.
	w = httptest.NewRecorder()
	api.assetMetadataItem(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-child", `{"owner":"child-updated"}`, "op", "operator", "tenant-a"), "dept-child", allPerms))
	if w.Code != http.StatusOK || st.meta["host-child"].Owner != "child-updated" {
		t.Fatalf("PUT child as child = %d %s meta=%+v", w.Code, w.Body.String(), st.meta["host-child"])
	}
	w = httptest.NewRecorder()
	api.assetMetadataItem(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-child", `{"owner":"nope"}`, "op", "operator", "tenant-a"), "dept-other", allPerms))
	if w.Code != http.StatusNotFound {
		t.Fatalf("PUT child as other = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.assetMetadataItem(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-child", `{"department_id":"dept-other"}`, "op", "operator", "tenant-a"), "dept-root", allPerms))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "outside permission group scope") {
		t.Fatalf("PUT child to other dept = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.assetMetadataItem(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-child", `{"department_id":"dept-root"}`, "op", "operator", "tenant-a"), "dept-child", allPerms))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "outside permission group scope") {
		t.Fatalf("PUT child to parent dept as child = %d %s", w.Code, w.Body.String())
	}

	// Registry export is filtered by department scope.
	w = httptest.NewRecorder()
	api.assetRegistryExport(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodGet, "/api/assets/registry/export", "", "op", "operator", "tenant-a"), "dept-root", allPerms))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" {
		t.Fatalf("scoped registry export = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	var entries []store.AssetRegistryEntry
	if err := json.Unmarshal(w.Body.Bytes(), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("scoped export entries = %+v", entries)
	}
	for _, entry := range entries {
		if entry.HostUUID != "host-root" && entry.HostUUID != "host-child" {
			t.Fatalf("scoped export leaked entry = %+v", entry)
		}
	}
	// Registry import validates existing and target departments against scope.
	w = httptest.NewRecorder()
	api.assetRegistryImport(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodPost, "/api/assets/registry/import", `{"dry_run":true,"assets":[{"host_uuid":"host-child","owner":"imported"}]}`, "op", "operator", "tenant-a"), "dept-root", allPerms))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"changed":1`) || st.meta["host-child"].Owner != "child-updated" {
		t.Fatalf("scoped registry import dry-run = %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		body string
		want string
	}{
		{`{"dry_run":true,"assets":[{"host_uuid":"host-other","owner":"x"}]}`, "asset outside permission group department scope"},
		{`{"dry_run":true,"assets":[{"host_uuid":"host-child","department_id":"dept-other"}]}`, "department_id is outside permission group scope"},
	} {
		w = httptest.NewRecorder()
		api.assetRegistryImport(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodPost, "/api/assets/registry/import", tc.body, "op", "operator", "tenant-a"), "dept-root", allPerms))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("scoped registry import %s = %d %s", tc.body, w.Code, w.Body.String())
		}
	}

	// DELETE is scoped too.
	w = httptest.NewRecorder()
	api.assetMetadataItem(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodDelete, "/api/assets/metadata/host-other", "", "op", "operator", "tenant-a"), "dept-root", allPerms))
	if w.Code != http.StatusNotFound {
		t.Fatalf("DELETE other as root = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.assetMetadataItem(w, withDepartmentScopeRequest(iamCtxRequest(http.MethodDelete, "/api/assets/metadata/host-root", "", "op", "operator", "tenant-a"), "dept-root", allPerms))
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE root as root = %d %s", w.Code, w.Body.String())
	}
	if _, exists := st.meta["host-root"]; exists {
		t.Fatal("scoped delete did not remove host-root metadata")
	}
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func TestDepartmentDeleteBlockedWhenUsedByPermissionGroup(t *testing.T) {
	st := newDepartmentMockStore()
	st.departments["tenant-a"] = []store.Department{
		{DepartmentID: "dept-1", TenantID: "tenant-a", Code: "eng", Name: "Engineering"},
	}
	st.groupsByDept = map[string]int{"tenant-a|dept-1": 1}
	api := &API{store: st}
	w := httptest.NewRecorder()
	api.departmentItem(w, iamCtxRequest(http.MethodDelete, "/api/departments/dept-1", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "department is used by permission groups") {
		t.Fatalf("delete department used by group = %d %s", w.Code, w.Body.String())
	}
	if len(st.departments["tenant-a"]) != 1 {
		t.Fatalf("department deleted despite group scope: %+v", st.departments["tenant-a"])
	}
}
