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
	groups      map[string]*store.PermissionGroup
	departments map[string]*store.Department
	nextID      int
}

func newPermissionGroupMockStore() *permissionGroupMockStore {
	return &permissionGroupMockStore{
		iamMockStore: newIAMMockStore(),
		groups:       map[string]*store.PermissionGroup{},
		departments:  map[string]*store.Department{},
	}
}

func (m *permissionGroupMockStore) GetDepartment(_ context.Context, tenantID, departmentID string) (*store.Department, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.departments[tenantID+"|"+departmentID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copied := *d
	return &copied, nil
}

func (m *permissionGroupMockStore) ListDepartments(_ context.Context, tenantID string) ([]store.Department, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.Department{}
	for _, d := range m.departments {
		if d.TenantID == tenantID {
			out = append(out, *d)
		}
	}
	return out, nil
}

func (m *permissionGroupMockStore) CountPermissionGroupsForDepartment(_ context.Context, tenantID, departmentID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, group := range m.groups {
		if group.TenantID == tenantID && group.DepartmentID == departmentID {
			n++
		}
	}
	return n, nil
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
	if saved.DepartmentID == "" {
		saved.DepartmentID = ""
	}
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
	existing.DepartmentID = g.DepartmentID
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

func (m *permissionGroupMockStore) CountAPITokensWithPermissionGroup(_ context.Context, tenantID, groupID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, tok := range m.tokensByID {
		if tok.TenantID == tenantID && tok.RevokedAt == nil && tok.PermissionGroupID != nil && *tok.PermissionGroupID == groupID {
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

func TestAPITokenPermissionScopingLiveResolution(t *testing.T) {
	st := newPermissionGroupMockStore()
	group, err := st.CreatePermissionGroup(context.Background(), &store.PermissionGroup{
		TenantID: "tenant-a", Name: "Case Tokens", Permissions: []string{"cases:read", "cases:write"},
	})
	if err != nil {
		t.Fatal(err)
	}
	otherGroup, err := st.CreatePermissionGroup(context.Background(), &store.PermissionGroup{
		TenantID: "tenant-b", Name: "Other", Permissions: []string{"findings:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	api := &API{store: st, revoked: newRevocationCache()}

	// Validation: admin role + group rejected, unknown/cross-tenant group rejected.
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"name":"admin-token","role":"admin","permission_group_id":"` + group.GroupID + `"}`, http.StatusBadRequest},
		{`{"name":"missing","role":"operator","permission_group_id":"missing"}`, http.StatusBadRequest},
		{`{"name":"cross","role":"viewer","permission_group_id":"` + otherGroup.GroupID + `"}`, http.StatusBadRequest},
		{`{"name":"cases-ci","role":"viewer","permission_group_id":"` + group.GroupID + `"}`, http.StatusCreated},
	} {
		w := httptest.NewRecorder()
		api.adminAPITokens(w, iamCtxRequest(http.MethodPost, "/api/admin/api-tokens", tc.body, "root", "admin", "tenant-a"))
		if w.Code != tc.want {
			t.Fatalf("create scoped token %s = %d %s, want %d", tc.body, w.Code, w.Body.String(), tc.want)
		}
		if tc.want == http.StatusCreated {
			var resp struct {
				Token             string  `json:"token"`
				TokenID           string  `json:"token_id"`
				PermissionGroupID *string `json:"permission_group_id"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Token == "" || resp.PermissionGroupID == nil || *resp.PermissionGroupID != group.GroupID {
				t.Fatalf("scoped token create response = %+v", resp)
			}
			stored := st.tokensByID[resp.TokenID]
			if stored == nil || stored.PermissionGroupID == nil || *stored.PermissionGroupID != group.GroupID {
				t.Fatalf("stored scoped token = %+v", stored)
			}
			lastAudit := st.audit[len(st.audit)-1]
			if lastAudit.Action != "IAM_API_TOKEN_CREATE" || !strings.Contains(lastAudit.Details, "permission_group="+group.GroupID) {
				t.Fatalf("scoped token create audit = %+v", lastAudit)
			}
			actor, role, tenant, _, perms, scoped, _, _, ok := api.verifyAPIToken(context.Background(), resp.Token)
			if !ok || !scoped || actor != "api-token:cases-ci" || role != "viewer" || tenant != "tenant-a" ||
				strings.Join(perms, ",") != "cases:read,cases:write" {
				t.Fatalf("verify scoped token = %q %q %q %v scoped=%v ok=%v", actor, role, tenant, perms, scoped, ok)
			}

			// Token is enforced through the real auth + scope middleware chain.
			okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
			chain := AuthMiddlewareWithTokens([]byte("scoped-token-secret"), []byte("agent-secret"), false, nil, nil, api.verifyAPIToken)(ScopeEnforce(okHandler))
			for _, tc := range []struct {
				method, path string
				want         int
			}{
				{http.MethodGet, "/api/cases", http.StatusOK},
				{http.MethodPost, "/api/cases", http.StatusOK},
				{http.MethodGet, "/api/findings", http.StatusForbidden},
				{http.MethodPost, "/api/policies/create", http.StatusForbidden},
				{http.MethodGet, "/api/admin/users", http.StatusForbidden},
			} {
				req := httptest.NewRequest(tc.method, tc.path, nil)
				req.Header.Set("Authorization", "Bearer "+resp.Token)
				w := httptest.NewRecorder()
				chain.ServeHTTP(w, req)
				if w.Code != tc.want {
					t.Fatalf("scoped token %s %s = %d %s, want %d", tc.method, tc.path, w.Code, w.Body.String(), tc.want)
				}
			}

			// Group permission changes apply to existing API tokens immediately.
			updated, err := st.UpdatePermissionGroup(context.Background(), &store.PermissionGroup{
				GroupID: group.GroupID, TenantID: "tenant-a", Name: group.Name,
				Permissions: []string{"findings:read"},
			})
			if err != nil || len(updated.Permissions) != 1 {
				t.Fatalf("update group = %+v err=%v", updated, err)
			}
			_, _, _, _, perms, scoped, _, _, ok = api.verifyAPIToken(context.Background(), resp.Token)
			if !ok || !scoped || strings.Join(perms, ",") != "findings:read" {
				t.Fatalf("verify after group update = %v scoped=%v ok=%v", perms, scoped, ok)
			}
			req := httptest.NewRequest(http.MethodGet, "/api/cases", nil)
			req.Header.Set("Authorization", "Bearer "+resp.Token)
			w := httptest.NewRecorder()
			chain.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("old cases permission after group update = %d", w.Code)
			}
			req = httptest.NewRequest(http.MethodGet, "/api/findings", nil)
			req.Header.Set("Authorization", "Bearer "+resp.Token)
			w = httptest.NewRecorder()
			chain.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("new findings permission after group update = %d", w.Code)
			}

			// Active token assignment blocks group deletion; revoking token allows it.
			w = httptest.NewRecorder()
			api.adminPermissionGroupItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/permission-groups/"+group.GroupID, "", "root", "admin", "tenant-a"))
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "assigned to users or API tokens") {
				t.Fatalf("delete group with token = %d %s", w.Code, w.Body.String())
			}
			w = httptest.NewRecorder()
			api.adminAPITokens(w, iamCtxRequest(http.MethodDelete, "/api/admin/api-tokens?id="+resp.TokenID, "", "root", "admin", "tenant-a"))
			if w.Code != http.StatusOK {
				t.Fatalf("revoke scoped token = %d %s", w.Code, w.Body.String())
			}
			if _, _, _, _, _, _, _, _, ok := api.verifyAPIToken(context.Background(), resp.Token); ok {
				t.Fatal("revoked scoped token must not verify")
			}
		}
	}

	// A token whose group disappears fails closed.
	raw := "jn_" + strings.Repeat("cd", 32)
	orphanGroup := group.GroupID
	if err := st.CreateAPIToken(context.Background(), &store.APIToken{
		TokenID: "tok-orphan", Name: "orphan", Prefix: raw[:12], TokenHash: tokenHash(raw),
		Role: "viewer", TenantID: "tenant-a", PermissionGroupID: &orphanGroup,
	}); err != nil {
		t.Fatal(err)
	}
	delete(st.groups, group.GroupID)
	if _, _, _, _, _, _, _, _, ok := api.verifyAPIToken(context.Background(), raw); ok {
		t.Fatal("token with missing permission group must not verify")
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
