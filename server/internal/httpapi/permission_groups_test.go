package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/store"
)

type permissionGroupMockStore struct {
	*iamMockStore
	groups map[string]*store.PermissionGroup
	nextID int
}

func newPermissionGroupMockStore() *permissionGroupMockStore {
	return &permissionGroupMockStore{iamMockStore: newIAMMockStore(), groups: map[string]*store.PermissionGroup{}}
}

func clonePermissionGroup(g *store.PermissionGroup) *store.PermissionGroup {
	c := *g
	c.Permissions = append([]string{}, g.Permissions...)
	return &c
}

func (m *permissionGroupMockStore) ListPermissionGroups(_ context.Context, tenantID string) ([]store.PermissionGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.PermissionGroup{}
	for _, g := range m.groups {
		if g.TenantID == tenantID {
			out = append(out, *clonePermissionGroup(g))
		}
	}
	return out, nil
}

func (m *permissionGroupMockStore) GetPermissionGroup(_ context.Context, tenantID, groupID string) (*store.PermissionGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[groupID]
	if !ok || g.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	return clonePermissionGroup(g), nil
}

func (m *permissionGroupMockStore) CreatePermissionGroup(_ context.Context, g *store.PermissionGroup) (*store.PermissionGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.groups {
		if existing.TenantID == g.TenantID && existing.Name == g.Name {
			return nil, &pgconn.PgError{Code: "23505"}
		}
	}
	m.nextID++
	saved := clonePermissionGroup(g)
	saved.GroupID = fmt.Sprintf("pg-%d", m.nextID)
	saved.CreatedAt = time.Now().UTC()
	saved.UpdatedAt = saved.CreatedAt
	m.groups[saved.GroupID] = saved
	return clonePermissionGroup(saved), nil
}

func (m *permissionGroupMockStore) UpdatePermissionGroup(_ context.Context, g *store.PermissionGroup) (*store.PermissionGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.groups[g.GroupID]
	if !ok || existing.TenantID != g.TenantID {
		return nil, pgx.ErrNoRows
	}
	for id, other := range m.groups {
		if id != g.GroupID && other.TenantID == g.TenantID && other.Name == g.Name {
			return nil, &pgconn.PgError{Code: "23505"}
		}
	}
	existing.Name = g.Name
	existing.Description = g.Description
	existing.Permissions = append([]string{}, g.Permissions...)
	existing.UpdatedAt = time.Now().UTC()
	return clonePermissionGroup(existing), nil
}

func (m *permissionGroupMockStore) DeletePermissionGroup(_ context.Context, tenantID, groupID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[groupID]
	if !ok || g.TenantID != tenantID {
		return false, nil
	}
	for _, u := range m.users {
		if u.TenantID == tenantID && u.PermissionGroupID != nil && *u.PermissionGroupID == groupID {
			return false, nil
		}
	}
	delete(m.groups, groupID)
	return true, nil
}

func (m *permissionGroupMockStore) CountLocalUsersWithPermissionGroup(_ context.Context, tenantID, groupID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, u := range m.users {
		if u.TenantID == tenantID && u.PermissionGroupID != nil && *u.PermissionGroupID == groupID {
			n++
		}
	}
	return n, nil
}

func (m *permissionGroupMockStore) ListLocalUsersByPermissionGroup(_ context.Context, tenantID, groupID string) ([]store.LocalUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.LocalUser{}
	for _, u := range m.users {
		if u.TenantID == tenantID && u.PermissionGroupID != nil && *u.PermissionGroupID == groupID {
			out = append(out, *cloneLocalUser(u))
		}
	}
	return out, nil
}

func TestAdminPermissionGroupsCRUDAndUserAssignment(t *testing.T) {
	st := newPermissionGroupMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	// Catalog.
	w := httptest.NewRecorder()
	api.adminPermissions(w, iamCtxRequest(http.MethodGet, "/api/admin/permissions", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"cases:write"`) || !strings.Contains(w.Body.String(), `"findings:read"`) {
		t.Fatalf("catalog = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPermissions(w, iamCtxRequest(http.MethodPost, "/api/admin/permissions", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST catalog = %d", w.Code)
	}

	// Validation matrix.
	for _, bad := range []string{
		`not-json`,
		`{"name":"","permissions":["cases:read"]}`,
		fmt.Sprintf(`{"name":"%s","permissions":["cases:read"]}`, strings.Repeat("n", 65)),
		`{"name":"ok","description":"bad\u0001","permissions":["cases:read"]}`,
		`{"name":"ok","permissions":["cases:destroy"]}`,
	} {
		w = httptest.NewRecorder()
		api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad group %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Create dedupes/sorts permissions and audits; duplicate name conflicts.
	body := `{"name":"SOC Analyst","description":"Triage","permissions":["cases:write","cases:read","cases:read"]}`
	w = httptest.NewRecorder()
	api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups", body, "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create group = %d %s", w.Code, w.Body.String())
	}
	var created store.PermissionGroup
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.GroupID == "" || created.Name != "SOC Analyst" || strings.Join(created.Permissions, ",") != "cases:read,cases:write" {
		t.Fatalf("created group = %+v", created)
	}
	w = httptest.NewRecorder()
	api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups", body, "root", "admin", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate group = %d %s", w.Code, w.Body.String())
	}
	// Same name allowed in another tenant.
	w = httptest.NewRecorder()
	api.adminPermissionGroups(w, iamCtxRequest(http.MethodPost, "/api/admin/permission-groups", `{"name":"SOC Analyst","permissions":["findings:read"]}`, "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create other tenant group = %d %s", w.Code, w.Body.String())
	}
	// Cross-tenant item access is 404.
	w = httptest.NewRecorder()
	api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodGet, "/api/admin/permission-groups/"+created.GroupID, "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get group = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodPut, "/api/admin/permission-groups/"+created.GroupID, `{"name":"Hijack","permissions":["findings:read"]}`, "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant put group = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/permission-groups/"+created.GroupID, "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete group = %d", w.Code)
	}

	// User assignment: reject admin users, unknown and cross-tenant groups.
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"username":"root","password":"correct-horse-battery","role":"admin","permission_group_id":"` + created.GroupID + `"}`, http.StatusBadRequest},
		{`{"username":"bob","password":"correct-horse-battery","role":"operator","permission_group_id":"missing"}`, http.StatusBadRequest},
		{`{"username":"carol","password":"correct-horse-battery","role":"viewer","permission_group_id":"pg-2"}`, http.StatusBadRequest},
		{`{"username":"alice","password":"correct-horse-battery","role":"operator","permission_group_id":"` + created.GroupID + `"}`, http.StatusOK},
	} {
		w = httptest.NewRecorder()
		api.adminUsers(w, iamCtxRequest(http.MethodPost, "/api/admin/users", tc.body, "root", "admin", "tenant-a"))
		if w.Code != tc.want {
			t.Fatalf("assign group %s = %d %s, want %d", tc.body, w.Code, w.Body.String(), tc.want)
		}
	}
	if st.users["alice"].PermissionGroupID == nil || *st.users["alice"].PermissionGroupID != created.GroupID {
		t.Fatalf("alice assignment = %+v", st.users["alice"])
	}

	// Group update revokes assigned users' sessions and audits.
	w = httptest.NewRecorder()
	api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodPut, "/api/admin/permission-groups/"+created.GroupID,
		`{"name":"SOC Analyst","description":"Expanded","permissions":["cases:read","findings:read"]}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"findings:read"`) {
		t.Fatalf("update group = %d %s", w.Code, w.Body.String())
	}
	if api.revoked.before("alice") == 0 {
		t.Fatal("group update should revoke assigned user sessions")
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "IAM_PERMISSION_GROUP_UPDATE" || !strings.Contains(lastAudit.Details, "revoked_sessions=1") {
		t.Fatalf("group update audit = %+v", lastAudit)
	}

	// Assigned group cannot be deleted.
	w = httptest.NewRecorder()
	api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/permission-groups/"+created.GroupID, "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "assigned to users") {
		t.Fatalf("delete assigned group = %d %s", w.Code, w.Body.String())
	}

	// Clearing assignment via adminUsers revokes sessions and allows deletion.
	w = httptest.NewRecorder()
	api.adminUsers(w, iamCtxRequest(http.MethodPost, "/api/admin/users", `{"username":"alice","role":"operator","permission_group_id":""}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"permission_group_id":"`+created.GroupID) {
		t.Fatalf("clear group = %d %s", w.Code, w.Body.String())
	}
	if st.users["alice"].PermissionGroupID != nil {
		t.Fatalf("alice group after clear = %v", st.users["alice"].PermissionGroupID)
	}
	w = httptest.NewRecorder()
	api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/permission-groups/"+created.GroupID, "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete group = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/permission-groups/"+created.GroupID, "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second delete group = %d", w.Code)
	}
	actions := strings.Join(st.auditActions(), ",")
	if !strings.Contains(actions, "IAM_PERMISSION_GROUP_CREATE") || !strings.Contains(actions, "IAM_PERMISSION_GROUP_DELETE") {
		t.Fatalf("group audits = %s", actions)
	}
}

func TestScopedLoginAndPermissionEnforcement(t *testing.T) {
	st := newPermissionGroupMockStore()
	group, err := st.CreatePermissionGroup(context.Background(), &store.PermissionGroup{
		TenantID: "tenant-a", Name: "Case Triage", Permissions: []string{"cases:read", "cases:write"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct-horse-battery"), bcrypt.MinCost)
	if err := st.UpsertLocalUser(context.Background(), &store.LocalUser{
		Username: "alice", PasswordHash: string(hash), Role: "operator", TenantID: "tenant-a",
		Status: "active", PermissionGroupID: &group.GroupID,
	}); err != nil {
		t.Fatal(err)
	}
	secret := []byte("scoped-secret")
	login := LoginHandler(secret, false, nil, st)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"alice","password":"correct-horse-battery"}`))
	login(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped login = %d %s", w.Code, w.Body.String())
	}
	var resp LoginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Token == "" || resp.Role != "operator" || !resp.Scoped || resp.PermissionGroup != group.GroupID ||
		strings.Join(resp.Permissions, ",") != "cases:read,cases:write" {
		t.Fatalf("scoped login response = %+v", resp)
	}
	payload, err := VerifyTokenPayload(resp.Token, secret)
	if err != nil || payload.PermissionGroup != group.GroupID || strings.Join(payload.Permissions, ",") != "cases:read,cases:write" {
		t.Fatalf("scoped token payload = %+v err=%v", payload, err)
	}
	// Legacy verifier still extracts subject/role/tenant.
	sub, role, tenant, _, err := VerifyToken(resp.Token, secret)
	if err != nil || sub != "alice" || role != "operator" || tenant != "tenant-a" {
		t.Fatalf("legacy verify scoped token = %s/%s/%s err=%v", sub, role, tenant, err)
	}

	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	chain := AuthMiddlewareWithTokens(secret, secret, false, nil, nil, nil)(ScopeEnforce(RequireRole([]string{"operator", "admin"})(ok)))
	for _, tc := range []struct {
		method, path string
		want         int
		token        string
	}{
		{http.MethodGet, "/api/cases", http.StatusOK, resp.Token},
		{http.MethodPost, "/api/cases", http.StatusOK, resp.Token},
		{http.MethodPost, "/api/cases/case-1/evidence", http.StatusOK, resp.Token},
		{http.MethodGet, "/api/findings", http.StatusForbidden, resp.Token},
		{http.MethodPost, "/api/findings/bulk-update", http.StatusForbidden, resp.Token},
		{http.MethodPost, "/api/policies/create", http.StatusForbidden, resp.Token},
		{http.MethodGet, "/api/overview", http.StatusForbidden, resp.Token},
		{http.MethodPost, "/api/auth/change-password", http.StatusOK, resp.Token},
		{http.MethodGet, "/api/admin/users", http.StatusForbidden, resp.Token},
		{http.MethodDelete, "/api/unknown-write", http.StatusForbidden, resp.Token},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		chain.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatalf("%s %s = %d %s, want %d", tc.method, tc.path, w.Code, w.Body.String(), tc.want)
		}
	}

	// Unscoped operator tokens pass through ScopeEnforce unchanged.
	opToken, err := GenerateToken("op", "operator", "tenant-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/findings", nil)
	req.Header.Set("Authorization", "Bearer "+opToken)
	w = httptest.NewRecorder()
	chain.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("unscoped operator findings = %d %s", w.Code, w.Body.String())
	}

	// Scoped sessions can never satisfy admin-only guards, even with forged
	// admin:* permission names.
	scopedAdminCtx := WithScopedPermissions(context.WithValue(context.Background(), RoleContextKey, "admin"), []string{"admin:read", "admin:write"})
	req = httptest.NewRequest(http.MethodGet, "/api/audit-logs", nil).WithContext(scopedAdminCtx)
	w = httptest.NewRecorder()
	RequireRole([]string{"admin"})(ok).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("scoped admin-only guard = %d, want 403", w.Code)
	}

	// A scoped session whose stored base role is admin is still not admin for
	// inline admin checks.
	scopedAdmin := WithScopedPermissions(context.WithValue(context.Background(), RoleContextKey, "admin"), []string{"settings:write"})
	adminReq := httptest.NewRequest(http.MethodPut, "/api/tenant/settings", nil).WithContext(scopedAdmin)
	if isAdminRequest(adminReq) {
		t.Fatal("scoped admin role must not pass isAdminRequest")
	}
	w = httptest.NewRecorder()
	if requireAdminRole(w, adminReq) || w.Code != http.StatusForbidden {
		t.Fatalf("requireAdminRole scoped admin = %d", w.Code)
	}

	// requireWriteRole is path-scoped for permission groups.
	for _, tc := range []struct {
		path string
		ctx  context.Context
		want bool
	}{
		{"/api/cases", scopedAdminCtx, false},
		{"/api/cases", WithScopedPermissions(context.Background(), []string{"cases:write"}), true},
		{"/api/cases", WithScopedPermissions(context.Background(), []string{"cases:read"}), false},
		{"/api/unknown", WithScopedPermissions(context.Background(), []string{"cases:write"}), false},
		{"/api/cases", context.WithValue(context.Background(), RoleContextKey, "operator"), true},
		{"/api/cases", context.WithValue(context.Background(), RoleContextKey, "viewer"), false},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, nil).WithContext(tc.ctx)
		w := httptest.NewRecorder()
		if got := requireWriteRole(w, req); got != tc.want {
			t.Fatalf("requireWriteRole %s = %t, want %t", tc.path, got, tc.want)
		}
	}
}
