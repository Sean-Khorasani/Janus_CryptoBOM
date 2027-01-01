package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/store"
)

type scimMockStore struct {
	*iamMockStore
	profiles         map[string]*store.SCIMProfile
	permissionGroups map[string]*store.PermissionGroup
	departments      map[string]*store.Department
	maxLocalUsers    int
	nextGroupID      int
}

func newSCIMMockStore() *scimMockStore {
	return &scimMockStore{
		iamMockStore:     newIAMMockStore(),
		profiles:         map[string]*store.SCIMProfile{},
		permissionGroups: map[string]*store.PermissionGroup{},
		departments:      map[string]*store.Department{},
	}
}

func scimCopyPermissionGroup(g *store.PermissionGroup) *store.PermissionGroup {
	c := *g
	c.Permissions = append([]string{}, g.Permissions...)
	return &c
}

func (m *scimMockStore) ListDepartments(_ context.Context, tenantID string) ([]store.Department, error) {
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

func (m *scimMockStore) GetDepartment(_ context.Context, tenantID, departmentID string) (*store.Department, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.departments[tenantID+"|"+departmentID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copied := *d
	return &copied, nil
}

func (m *scimMockStore) ListPermissionGroups(_ context.Context, tenantID string) ([]store.PermissionGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.PermissionGroup{}
	for _, g := range m.permissionGroups {
		if g.TenantID == tenantID {
			out = append(out, *scimCopyPermissionGroup(g))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *scimMockStore) GetPermissionGroup(_ context.Context, tenantID, groupID string) (*store.PermissionGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.permissionGroups[groupID]
	if !ok || g.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	return scimCopyPermissionGroup(g), nil
}

func (m *scimMockStore) CreatePermissionGroup(_ context.Context, g *store.PermissionGroup) (*store.PermissionGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.permissionGroups {
		if existing.TenantID == g.TenantID && existing.Name == g.Name {
			return nil, &pgconn.PgError{Code: "23505"}
		}
	}
	m.nextGroupID++
	saved := scimCopyPermissionGroup(g)
	if saved.GroupID == "" {
		saved.GroupID = fmt.Sprintf("pg-%d", m.nextGroupID)
	}
	now := time.Now().UTC()
	saved.CreatedAt = now
	saved.UpdatedAt = now
	m.permissionGroups[saved.GroupID] = saved
	return scimCopyPermissionGroup(saved), nil
}

func (m *scimMockStore) UpdatePermissionGroup(_ context.Context, g *store.PermissionGroup) (*store.PermissionGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.permissionGroups[g.GroupID]
	if !ok || existing.TenantID != g.TenantID {
		return nil, pgx.ErrNoRows
	}
	for id, other := range m.permissionGroups {
		if id != g.GroupID && other.TenantID == g.TenantID && other.Name == g.Name {
			return nil, &pgconn.PgError{Code: "23505"}
		}
	}
	updated := scimCopyPermissionGroup(g)
	updated.CreatedBy = existing.CreatedBy
	updated.CreatedAt = existing.CreatedAt
	updated.UpdatedAt = time.Now().UTC()
	m.permissionGroups[g.GroupID] = updated
	return scimCopyPermissionGroup(updated), nil
}

func (m *scimMockStore) DeletePermissionGroup(_ context.Context, tenantID, groupID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.permissionGroups[groupID]
	if !ok || g.TenantID != tenantID {
		return false, nil
	}
	for _, u := range m.users {
		if u.TenantID == tenantID && u.PermissionGroupID != nil && *u.PermissionGroupID == groupID {
			return false, nil
		}
	}
	for _, tok := range m.tokensByID {
		if tok.TenantID == tenantID && tok.RevokedAt == nil && tok.PermissionGroupID != nil && *tok.PermissionGroupID == groupID {
			return false, nil
		}
	}
	delete(m.permissionGroups, groupID)
	return true, nil
}

func (m *scimMockStore) CountLocalUsersWithPermissionGroup(_ context.Context, tenantID, groupID string) (int, error) {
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

func (m *scimMockStore) ListLocalUsersByPermissionGroup(_ context.Context, tenantID, groupID string) ([]store.LocalUser, error) {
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

func (m *scimMockStore) CountAPITokensWithPermissionGroup(_ context.Context, tenantID, groupID string) (int, error) {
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

func (m *scimMockStore) GetSCIMProfile(_ context.Context, username string) (*store.SCIMProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[username]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	c := *p
	return &c, nil
}

func (m *scimMockStore) ListSCIMProfilesForTenant(_ context.Context, tenantID string) (map[string]store.SCIMProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]store.SCIMProfile{}
	for username, p := range m.profiles {
		if u, ok := m.users[username]; ok && u.TenantID == tenantID {
			out[username] = *p
		}
	}
	return out, nil
}

func (m *scimMockStore) UpsertSCIMProfile(_ context.Context, p *store.SCIMProfile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *p
	c.UpdatedAt = time.Now()
	m.profiles[p.Username] = &c
	p.UpdatedAt = c.UpdatedAt
	return nil
}

func (m *scimMockStore) DeleteLocalUser(ctx context.Context, username string) error {
	if err := m.iamMockStore.DeleteLocalUser(ctx, username); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.profiles, username)
	return nil
}

func (m *scimMockStore) GetTenantSettings(_ context.Context, tenantID string) (*store.TenantSettings, error) {
	s := store.DefaultTenantSettings(tenantID)
	s.MaxLocalUsers = m.maxLocalUsers
	return s, nil
}

func (m *scimMockStore) CountLocalUsersForTenant(_ context.Context, tenantID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, u := range m.users {
		if u.TenantID == tenantID {
			n++
		}
	}
	return n, nil
}

func scimDo(t *testing.T, h http.Handler, method, path, body, user, role, tenant string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, iamCtxRequest(method, path, body, user, role, tenant))
	return rec
}

func decodeSCIMUser(t *testing.T, rec *httptest.ResponseRecorder) scimUser {
	t.Helper()
	var u scimUser
	if err := json.Unmarshal(rec.Body.Bytes(), &u); err != nil {
		t.Fatalf("decode SCIM user: %v (%s)", err, rec.Body.String())
	}
	return u
}

func decodeSCIMError(t *testing.T, rec *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	var e struct {
		Schemas  []string `json:"schemas"`
		Status   string   `json:"status"`
		SCIMType string   `json:"scimType"`
		Detail   string   `json:"detail"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("decode SCIM error: %v (%s)", err, rec.Body.String())
	}
	if len(e.Schemas) != 1 || e.Schemas[0] != scimErrorSchema {
		t.Fatalf("error schemas = %v", e.Schemas)
	}
	return e.SCIMType, e.Detail
}

func TestSCIMDiscoveryAndRoleGate(t *testing.T) {
	st := newSCIMMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.scimDispatch))

	// Non-admin roles are forbidden by the route gate.
	for _, role := range []string{"viewer", "operator"} {
		rec := scimDo(t, h, http.MethodGet, "/scim/v2/Users", "", "u", role, "tenant-a")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s SCIM request: got %d, want 403", role, rec.Code)
		}
	}

	rec := scimDo(t, h, http.MethodGet, "/scim/v2/ServiceProviderConfig", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), scimContentType) {
		t.Fatalf("ServiceProviderConfig: %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	var cfg map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["patch"].(map[string]any)["supported"] != true || cfg["filter"].(map[string]any)["supported"] != true {
		t.Fatalf("ServiceProviderConfig capabilities = %v", cfg)
	}
	schemes, _ := cfg["authenticationSchemes"].([]any)
	if len(schemes) != 1 || schemes[0].(map[string]any)["type"] != "oauthbearertoken" {
		t.Fatalf("authenticationSchemes = %v", cfg["authenticationSchemes"])
	}
	if loc, _ := cfg["meta"].(map[string]any)["location"].(string); !strings.HasSuffix(loc, "/scim/v2/ServiceProviderConfig") {
		t.Fatalf("ServiceProviderConfig meta.location = %q", loc)
	}

	rec = scimDo(t, h, http.MethodGet, "/scim/v2/ResourceTypes", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("ResourceTypes: %d", rec.Code)
	}
	var rt scimListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rt); err != nil {
		t.Fatal(err)
	}
	if rt.TotalResults != 2 || rt.Schemas[0] != scimListSchema {
		t.Fatalf("ResourceTypes response = %+v", rt)
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Schemas", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), scimUserSchema) {
		t.Fatalf("Schemas: %d %s", rec.Code, rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Unknown", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown SCIM path: got %d, want 404", rec.Code)
	}
}

func TestSCIMUserLifecycleFiltersPaginationAndIsolation(t *testing.T) {
	st := newSCIMMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.scimDispatch))

	// Create: no password -> OIDC-only placeholder, viewer role, profile stored.
	rec := scimDo(t, h, http.MethodPost, "/scim/v2/Users",
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"alice","externalId":"ext-alice","emails":[{"value":"alice@example.test","primary":true}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create alice: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != scimContentType {
		t.Fatalf("create content-type = %q", rec.Header().Get("Content-Type"))
	}
	alice := decodeSCIMUser(t, rec)
	if alice.ID == "" || alice.UserName != "alice" || alice.ExternalID != "ext-alice" || !alice.Active ||
		len(alice.Emails) != 1 || alice.Emails[0].Value != "alice@example.test" {
		t.Fatalf("created alice = %+v", alice)
	}
	if loc := rec.Header().Get("Location"); !strings.HasSuffix(loc, "/scim/v2/Users/"+alice.ID) {
		t.Fatalf("Location = %q", loc)
	}
	stored, _ := st.GetLocalUser(context.Background(), "alice")
	if stored == nil || stored.Role != "viewer" || stored.TenantID != "tenant-a" || stored.Status != "active" || stored.PasswordHash != scimPlaceholderPW {
		t.Fatalf("stored alice = %+v", stored)
	}

	// Create with password hashes it (not placeholder); duplicate is 409 uniqueness.
	rec = scimDo(t, h, http.MethodPost, "/scim/v2/Users",
		`{"userName":"bob","password":"correct-horse-battery"}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create bob: %d %s", rec.Code, rec.Body.String())
	}
	bob := decodeSCIMUser(t, rec)
	bobStored, _ := st.GetLocalUser(context.Background(), "bob")
	if bobStored.PasswordHash == scimPlaceholderPW || bcrypt.CompareHashAndPassword([]byte(bobStored.PasswordHash), []byte("correct-horse-battery")) != nil {
		t.Fatalf("bob password hash not stored")
	}
	rec = scimDo(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"alice"}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate create: got %d, want 409", rec.Code)
	}
	if etype, _ := decodeSCIMError(t, rec); etype != "uniqueness" {
		t.Fatalf("duplicate scimType = %q", etype)
	}

	// Validation failures.
	for _, body := range []string{
		`{"userName":""}`,
		`{"userName":"has space"}`,
		`{"userName":"weird/slash"}`,
		`{"userName":"carol","emails":[{"value":"not-an-email"}]}`,
		`{"userName":"carol","password":"short"}`,
		`not-json`,
	} {
		rec = scimDo(t, h, http.MethodPost, "/scim/v2/Users", body, "admin-a", "admin", "tenant-a")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid create %q: got %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}

	// Tenant isolation: tenant-b sees none of tenant-a's users.
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Users", "", "admin-b", "admin", "tenant-b")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("tenant-b list leaked tenant-a users: %d %s", rec.Code, rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Users/"+alice.ID, "", "admin-b", "admin", "tenant-b")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("tenant-b get alice: got %d, want 404", rec.Code)
	}
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Users/"+alice.ID, "", "admin-b", "admin", "tenant-b")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("tenant-b delete alice: got %d, want 404", rec.Code)
	}

	// List + filter + pagination (sorted by userName: alice, bob).
	rec = scimDo(t, h, http.MethodGet, `/scim/v2/Users?filter=userName%20eq%20%22alice%22`, "", "admin-a", "admin", "tenant-a")
	var list scimListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.TotalResults != 1 || list.StartIndex != 1 || list.ItemsPerPage != 1 {
		t.Fatalf("filtered list = %+v", list)
	}
	resources := list.Resources.([]any)
	if len(resources) != 1 || resources[0].(map[string]any)["userName"] != "alice" {
		t.Fatalf("filtered resources = %v", resources)
	}
	rec = scimDo(t, h, http.MethodGet, `/scim/v2/Users?filter=externalId%20eq%20%22ext-alice%22`, "", "admin-a", "admin", "tenant-a")
	if !strings.Contains(rec.Body.String(), `"totalResults":1`) {
		t.Fatalf("externalId filter = %s", rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodGet, `/scim/v2/Users?filter=active%20eq%20true&startIndex=2&count=1`, "", "admin-a", "admin", "tenant-a")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.TotalResults != 2 || list.StartIndex != 2 || list.ItemsPerPage != 1 {
		t.Fatalf("paginated list = %+v", list)
	}
	if res := list.Resources.([]any); res[0].(map[string]any)["userName"] != "bob" {
		t.Fatalf("page 2 resource = %v", res)
	}
	for _, q := range []string{
		`filter=userName%20co%20%22a%22`,
		`filter=unknown%20eq%20%22x%22`,
		`filter=userName%20eq%20%22a%22%20and%20active%20eq%20true`,
		`count=999`,
		`startIndex=0`,
	} {
		rec = scimDo(t, h, http.MethodGet, "/scim/v2/Users?"+q, "", "admin-a", "admin", "tenant-a")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad query %q: got %d, want 400 (%s)", q, rec.Code, rec.Body.String())
		}
	}

	// GET by id and by username.
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Users/"+alice.ID, "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK || decodeSCIMUser(t, rec).UserName != "alice" {
		t.Fatalf("get alice by id: %d %s", rec.Code, rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Users/alice", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("get alice by username: %d", rec.Code)
	}

	// PUT replaces active/externalId/email; userName immutable.
	rec = scimDo(t, h, http.MethodPut, "/scim/v2/Users/"+alice.ID,
		`{"userName":"alice","active":false,"externalId":"ext-alice-2","emails":[{"value":"alice2@example.test"}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT alice: %d %s", rec.Code, rec.Body.String())
	}
	putUser := decodeSCIMUser(t, rec)
	if putUser.Active || putUser.ExternalID != "ext-alice-2" || putUser.Emails[0].Value != "alice2@example.test" {
		t.Fatalf("PUT alice result = %+v", putUser)
	}
	rec = scimDo(t, h, http.MethodPut, "/scim/v2/Users/"+alice.ID,
		`{"userName":"alice-renamed","active":true}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("rename via PUT: got %d, want 400", rec.Code)
	}
	if etype, _ := decodeSCIMError(t, rec); etype != "mutability" {
		t.Fatalf("rename scimType = %q", etype)
	}

	// PATCH: object value, active, externalId, emails, password; userName rejected.
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Users/"+alice.ID,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":true,"externalId":"ext-alice-3"}},{"op":"replace","path":"emails","value":[{"value":"alice3@example.test","primary":true}]},{"op":"replace","path":"password","value":"another-strong-pass"}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH alice: %d %s", rec.Code, rec.Body.String())
	}
	patched := decodeSCIMUser(t, rec)
	if !patched.Active || patched.ExternalID != "ext-alice-3" || patched.Emails[0].Value != "alice3@example.test" {
		t.Fatalf("PATCH alice result = %+v", patched)
	}
	aliceStored, _ := st.GetLocalUser(context.Background(), "alice")
	if aliceStored.Status != "active" || bcrypt.CompareHashAndPassword([]byte(aliceStored.PasswordHash), []byte("another-strong-pass")) != nil {
		t.Fatalf("PATCH active/password not persisted: %+v", aliceStored)
	}
	for _, body := range []string{
		`{"Operations":[{"op":"replace","path":"userName","value":"x"}]}`,
		`{"Operations":[{"op":"replace","path":"unknownAttr","value":"x"}]}`,
		`{"Operations":[{"op":"bogus","path":"active","value":true}]}`,
		`{"Operations":[{"op":"remove"}]}`,
	} {
		rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Users/"+alice.ID, body, "admin-a", "admin", "tenant-a")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad PATCH %q: got %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Users/"+alice.ID,
		`{"Operations":[{"op":"remove","path":"externalId"}]}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK || decodeSCIMUser(t, rec).ExternalID != "" {
		t.Fatalf("PATCH remove externalId: %d %s", rec.Code, rec.Body.String())
	}

	// DELETE removes the user and cascades the profile.
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Users/"+bob.ID, "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete bob: %d %s", rec.Code, rec.Body.String())
	}
	if u, _ := st.GetLocalUser(context.Background(), "bob"); u != nil {
		t.Fatalf("bob still exists after delete")
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Users/"+bob.ID, "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted bob: got %d, want 404", rec.Code)
	}

	// Audit trail covers SCIM user mutations without credential material.
	actions := map[string]int{}
	for _, al := range st.audit {
		actions[al.Action]++
		if strings.Contains(al.Details, "correct-horse-battery") || strings.Contains(al.Details, "another-strong-pass") {
			t.Fatalf("audit leaked password: %s", al.Details)
		}
	}
	if actions["SCIM_USER_CREATE"] < 2 || actions["SCIM_USER_UPDATE"] < 2 || actions["SCIM_USER_DELETE"] < 1 {
		t.Fatalf("missing audit actions: %v", actions)
	}
}

func TestSCIMQuotaAndLastAdminProtection(t *testing.T) {
	st := newSCIMMockStore()
	st.maxLocalUsers = 2
	api := &API{store: st, revoked: newRevocationCache()}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.scimDispatch))

	// Seed an active admin in tenant-a; quota allows one more user.
	hash := "!sso"
	seed := &store.LocalUser{Username: "root-a", PasswordHash: hash, Role: "admin", TenantID: "tenant-a", Status: "active"}
	if err := st.UpsertLocalUser(context.Background(), seed); err != nil {
		t.Fatal(err)
	}
	rec := scimDo(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"second"}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create second within quota: %d %s", rec.Code, rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"third"}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("create over quota: got %d, want 409", rec.Code)
	}
	if etype, _ := decodeSCIMError(t, rec); etype != "tooMany" {
		t.Fatalf("quota scimType = %q", etype)
	}

	// Last active admin cannot be deactivated, deleted, or removed via group.
	rootID := seed.UserID
	if rootID == "" {
		stored, _ := st.GetLocalUser(context.Background(), "root-a")
		rootID = stored.UserID
	}
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Users/"+rootID,
		`{"Operations":[{"op":"replace","path":"active","value":false}]}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("deactivate last admin: got %d, want 409", rec.Code)
	}
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Users/"+rootID, "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("delete last admin: got %d, want 409", rec.Code)
	}
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/admin",
		`{"Operations":[{"op":"remove","path":"members","value":[{"value":"`+rootID+`"}]}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("remove last admin via group: got %d, want 409", rec.Code)
	}

	// Self-delete via SCIM with matching actor is rejected.
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Users/root-a", "", "root-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("self delete: got %d, want 409", rec.Code)
	}
}

func TestSCIMGroupsRoleMapping(t *testing.T) {
	st := newSCIMMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.scimDispatch))

	seedUsers := []*store.LocalUser{
		{Username: "admin1", PasswordHash: "!sso", Role: "admin", TenantID: "tenant-a", Status: "active"},
		{Username: "op1", PasswordHash: "!sso", Role: "operator", TenantID: "tenant-a", Status: "active"},
		{Username: "viewer1", PasswordHash: "!sso", Role: "viewer", TenantID: "tenant-a", Status: "active"},
		{Username: "other-admin", PasswordHash: "!sso", Role: "admin", TenantID: "tenant-b", Status: "active"},
	}
	for _, u := range seedUsers {
		if err := st.UpsertLocalUser(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	stored, _ := st.GetLocalUser(context.Background(), "admin1")
	adminID := stored.UserID
	stored, _ = st.GetLocalUser(context.Background(), "op1")
	opID := stored.UserID
	stored, _ = st.GetLocalUser(context.Background(), "viewer1")
	viewerID := stored.UserID

	// List filters to the caller tenant and maps members to role groups.
	rec := scimDo(t, h, http.MethodGet, "/scim/v2/Groups", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list groups: %d %s", rec.Code, rec.Body.String())
	}
	var list scimListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.TotalResults != 3 || list.ItemsPerPage != 3 {
		t.Fatalf("groups list = %+v", list)
	}
	if strings.Contains(rec.Body.String(), "other-admin") || strings.Contains(rec.Body.String(), "tenant-b") {
		t.Fatalf("groups leaked cross-tenant members: %s", rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodGet, `/scim/v2/Groups?filter=displayName%20eq%20%22operator%22`, "", "admin-a", "admin", "tenant-a")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.TotalResults != 1 {
		t.Fatalf("filtered groups = %+v", list)
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Groups/admin", "", "admin-a", "admin", "tenant-a")
	var grp scimGroup
	if err := json.Unmarshal(rec.Body.Bytes(), &grp); err != nil {
		t.Fatal(err)
	}
	if grp.ID != "admin" || len(grp.Members) != 1 || grp.Members[0].Value != adminID {
		t.Fatalf("admin group = %+v", grp)
	}

	// Add to operator group elevates viewer1 -> operator.
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/operator",
		`{"Operations":[{"op":"add","path":"members","value":[{"value":"`+viewerID+`"}]}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("add to operator: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &grp); err != nil {
		t.Fatal(err)
	}
	if len(grp.Members) != 2 {
		t.Fatalf("operator group after add = %+v", grp)
	}
	if u, _ := st.GetLocalUser(context.Background(), "viewer1"); u.Role != "operator" {
		t.Fatalf("viewer1 role = %q, want operator", u.Role)
	}

	// Add to admin group elevates op1 -> admin (admin precedence preserved).
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/admin",
		`{"Operations":[{"op":"add","path":"members","value":[{"value":"`+opID+`"}]}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("add to admin: %d %s", rec.Code, rec.Body.String())
	}
	// Removing admin1 is allowed now that op1 is a second active admin.
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/admin",
		`{"Operations":[{"op":"remove","path":"members[value eq \"`+adminID+`\"]"}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("remove admin1: %d %s", rec.Code, rec.Body.String())
	}
	if u, _ := st.GetLocalUser(context.Background(), "admin1"); u.Role != "viewer" {
		t.Fatalf("removed admin1 role = %q, want viewer", u.Role)
	}
	if u, _ := st.GetLocalUser(context.Background(), "op1"); u.Role != "admin" {
		t.Fatalf("op1 role = %q, want admin", u.Role)
	}
	// Adding admin1 (now viewer) to operator group sets operator; adding to viewer does not demote.
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/operator",
		`{"Operations":[{"op":"add","value":{"members":[{"value":"admin1"}]}}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("add admin1 operator: %d %s", rec.Code, rec.Body.String())
	}
	if u, _ := st.GetLocalUser(context.Background(), "admin1"); u.Role != "operator" {
		t.Fatalf("admin1 role = %q, want operator", u.Role)
	}
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/viewer",
		`{"Operations":[{"op":"replace","path":"members","value":[{"value":"admin1"}]}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer group replace: %d %s", rec.Code, rec.Body.String())
	}
	if u, _ := st.GetLocalUser(context.Background(), "admin1"); u.Role != "operator" {
		t.Fatalf("viewer group replace demoted admin1 to %q", u.Role)
	}

	// PUT /Groups/operator replaces operator membership: admin1 (operator, not listed) -> viewer; op1 (admin) stays admin.
	rec = scimDo(t, h, http.MethodPut, "/scim/v2/Groups/operator",
		`{"displayName":"operator","members":[{"value":"`+viewerID+`"}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT operator: %d %s", rec.Code, rec.Body.String())
	}
	if u, _ := st.GetLocalUser(context.Background(), "admin1"); u.Role != "viewer" {
		t.Fatalf("admin1 after operator replace = %q, want viewer", u.Role)
	}
	if u, _ := st.GetLocalUser(context.Background(), "op1"); u.Role != "admin" {
		t.Fatalf("op1 admin demoted by operator replace: %q", u.Role)
	}
	if u, _ := st.GetLocalUser(context.Background(), "viewer1"); u.Role != "operator" {
		t.Fatalf("viewer1 after operator replace = %q, want operator", u.Role)
	}
	// PUT with a different displayName is rejected (immutable fixed group).
	rec = scimDo(t, h, http.MethodPut, "/scim/v2/Groups/operator",
		`{"displayName":"renamed","members":[]}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT renamed group: got %d, want 400", rec.Code)
	}

	// Custom group creation is supported; fixed role group deletion remains unsupported.
	rec = scimDo(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"new"}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST groups: got %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Groups/admin", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE groups: got %d, want 405", rec.Code)
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Groups/not-a-role", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown group: got %d, want 404", rec.Code)
	}
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/operator",
		`{"Operations":[{"op":"add","path":"members","value":[{"value":"missing-user"}]}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown member: got %d, want 400", rec.Code)
	}

	// Audit entries recorded without leaking unrelated tenants.
	foundPatch := false
	for _, al := range st.audit {
		if al.Action == "SCIM_GROUP_PATCH" {
			foundPatch = true
			if strings.Contains(al.Details, "other-admin") {
				t.Fatalf("group audit leaked other tenant: %s", al.Details)
			}
		}
	}
	if !foundPatch {
		t.Fatal("missing SCIM_GROUP_PATCH audit entry")
	}
}
