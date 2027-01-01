package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type membershipMockStore struct {
	*handlerMockStore
	users       map[string]*store.LocalUser
	memberships map[string]map[string]store.TenantMembership // username -> tenant -> membership
	blocked     map[string]bool
	audits      []store.AuditLog
}

func newMembershipMockStore() *membershipMockStore {
	return &membershipMockStore{
		handlerMockStore: &handlerMockStore{},
		users:            map[string]*store.LocalUser{},
		memberships:      map[string]map[string]store.TenantMembership{},
		blocked:          map[string]bool{},
	}
}

func (m *membershipMockStore) GetLocalUser(_ context.Context, username string) (*store.LocalUser, error) {
	if u, ok := m.users[username]; ok {
		copied := *u
		return &copied, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *membershipMockStore) ListTenantMembershipsForTenant(_ context.Context, tenantID string) ([]store.TenantMembership, error) {
	out := []store.TenantMembership{}
	for _, byTenant := range m.memberships {
		if membership, ok := byTenant[tenantID]; ok {
			out = append(out, membership)
		}
	}
	return out, nil
}

func (m *membershipMockStore) ListTenantMembershipsForUser(_ context.Context, username string) ([]store.TenantMembership, error) {
	out := []store.TenantMembership{}
	for _, membership := range m.memberships[username] {
		out = append(out, membership)
	}
	return out, nil
}

func (m *membershipMockStore) GetTenantMembership(_ context.Context, username, tenantID string) (*store.TenantMembership, error) {
	if byTenant, ok := m.memberships[username]; ok {
		if membership, ok := byTenant[tenantID]; ok {
			copied := membership
			return &copied, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *membershipMockStore) UpsertTenantMembership(_ context.Context, membership *store.TenantMembership, updatedBy string) (*store.TenantMembership, error) {
	if m.memberships[membership.Username] == nil {
		m.memberships[membership.Username] = map[string]store.TenantMembership{}
	}
	saved := *membership
	now := time.Now().UTC()
	if existing, ok := m.memberships[membership.Username][membership.TenantID]; ok {
		saved.CreatedBy = existing.CreatedBy
		saved.CreatedAt = existing.CreatedAt
	} else {
		saved.CreatedBy = updatedBy
		saved.CreatedAt = now
	}
	saved.UpdatedAt = now
	m.memberships[membership.Username][membership.TenantID] = saved
	return &saved, nil
}

func (m *membershipMockStore) DeleteTenantMembership(_ context.Context, tenantID, username string) (bool, error) {
	if byTenant, ok := m.memberships[username]; ok {
		if _, exists := byTenant[tenantID]; exists {
			delete(byTenant, tenantID)
			return true, nil
		}
	}
	return false, nil
}

func (m *membershipMockStore) TenantBlocked(_ context.Context, tenantID string) (bool, error) {
	return m.blocked[tenantID], nil
}

func (m *membershipMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestTenantMembershipAdminCRUDAndRoles(t *testing.T) {
	st := newMembershipMockStore()
	st.users["alice"] = &store.LocalUser{Username: "alice", Role: "viewer", TenantID: "tenant-a", Status: "active"}
	st.users["bob"] = &store.LocalUser{Username: "bob", Role: "viewer", TenantID: "tenant-a", Status: "disabled"}
	st.users["carol"] = &store.LocalUser{Username: "carol", Role: "operator", TenantID: "tenant-b", Status: "active"}
	api := &API{store: st}

	// Admin-only collection.
	for _, role := range []string{"viewer", "operator"} {
		w := httptest.NewRecorder()
		api.adminTenantMemberships(w, iamCtxRequest(http.MethodGet, "/api/admin/tenant-memberships", "", "u-"+role, role, "tenant-a"))
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s GET memberships = %d", role, w.Code)
		}
	}
	w := httptest.NewRecorder()
	api.adminTenantMemberships(w, iamCtxRequest(http.MethodGet, "/api/admin/tenant-memberships", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || !strings.Contains(w.Body.String(), "[]") {
		t.Fatalf("empty memberships = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	for _, bad := range []string{`not-json`, `{"username":"","role":"viewer"}`, `{"username":"carol","role":"owner"}`} {
		w = httptest.NewRecorder()
		api.adminTenantMemberships(w, iamCtxRequest(http.MethodPost, "/api/admin/tenant-memberships", bad, "admin-a", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad membership %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.adminTenantMemberships(w, iamCtxRequest(http.MethodPost, "/api/admin/tenant-memberships", `{"username":"missing","role":"viewer"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing user = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminTenantMemberships(w, iamCtxRequest(http.MethodPost, "/api/admin/tenant-memberships", `{"username":"bob","role":"viewer"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "user is not active") {
		t.Fatalf("inactive user = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminTenantMemberships(w, iamCtxRequest(http.MethodPost, "/api/admin/tenant-memberships", `{"username":"alice","role":"operator"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "already belongs to this tenant") {
		t.Fatalf("primary tenant grant = %d %s", w.Code, w.Body.String())
	}

	// Grant and then update via POST (same tenant).
	w = httptest.NewRecorder()
	api.adminTenantMemberships(w, iamCtxRequest(http.MethodPost, "/api/admin/tenant-memberships", `{"username":"carol","role":"operator"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"username":"carol"`) || !strings.Contains(w.Body.String(), `"tenant_id":"tenant-a"`) || !strings.Contains(w.Body.String(), `"role":"operator"`) {
		t.Fatalf("grant = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminTenantMemberships(w, iamCtxRequest(http.MethodPost, "/api/admin/tenant-memberships", `{"username":"carol","role":"admin"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"role":"admin"`) {
		t.Fatalf("post update = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminTenantMemberships(w, iamCtxRequest(http.MethodGet, "/api/admin/tenant-memberships", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), `"username":"carol"`) {
		t.Fatalf("list memberships = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminTenantMemberships(w, iamCtxRequest(http.MethodGet, "/api/admin/tenant-memberships", "", "admin-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("tenant isolation = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	// PUT update validation/isolation/success.
	updateBody := `{"role":"viewer"}`
	w = httptest.NewRecorder()
	api.adminTenantMembershipItem(w, iamCtxRequest(http.MethodPut, "/api/admin/tenant-memberships/carol", `{"role":"owner"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PUT bad role = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminTenantMembershipItem(w, iamCtxRequest(http.MethodPut, "/api/admin/tenant-memberships/alice", updateBody, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("PUT missing membership = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminTenantMembershipItem(w, iamCtxRequest(http.MethodPut, "/api/admin/tenant-memberships/carol", updateBody, "admin-b", "admin", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("PUT cross-tenant = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminTenantMembershipItem(w, iamCtxRequest(http.MethodPut, "/api/admin/tenant-memberships/carol", updateBody, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"role":"viewer"`) {
		t.Fatalf("PUT update = %d %s", w.Code, w.Body.String())
	}

	// DELETE isolation/success/idempotency.
	w = httptest.NewRecorder()
	api.adminTenantMembershipItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/tenant-memberships/carol", "", "admin-b", "admin", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("DELETE cross-tenant = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminTenantMembershipItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/tenant-memberships/carol", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"revoked"`) {
		t.Fatalf("DELETE membership = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminTenantMembershipItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/tenant-memberships/carol", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("DELETE already revoked = %d", w.Code)
	}
	if len(st.audits) != 4 {
		t.Fatalf("audits = %+v", st.audits)
	}
	wantActions := []string{"TENANT_MEMBERSHIP_GRANT", "TENANT_MEMBERSHIP_UPDATE", "TENANT_MEMBERSHIP_UPDATE", "TENANT_MEMBERSHIP_REVOKE"}
	for i, want := range wantActions {
		if st.audits[i].Action != want || !strings.Contains(st.audits[i].Details, "tenant=tenant-a") {
			t.Fatalf("audit[%d] = %+v, want %s", i, st.audits[i], want)
		}
	}
}

func TestAuthMembershipsAndSwitchTenant(t *testing.T) {
	st := newMembershipMockStore()
	st.users["alice"] = &store.LocalUser{Username: "alice", Role: "operator", TenantID: "tenant-a", Status: "active"}
	st.users["disabled"] = &store.LocalUser{Username: "disabled", Role: "viewer", TenantID: "tenant-a", Status: "disabled"}
	st.memberships["alice"] = map[string]store.TenantMembership{
		"tenant-b": {Username: "alice", TenantID: "tenant-b", Role: "admin"},
		"tenant-d": {Username: "alice", TenantID: "tenant-d", Role: "viewer"},
	}
	st.blocked["tenant-d"] = true
	api := &API{store: st, jwtSecret: []byte("membership-secret")}

	// Membership listing for local user, current in primary vs switched tenant.
	w := httptest.NewRecorder()
	api.authMemberships(w, iamCtxRequest(http.MethodGet, "/api/auth/memberships", "", "alice", "operator", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "3" {
		t.Fatalf("auth memberships = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	var options []tenantMembershipOption
	if err := json.Unmarshal(w.Body.Bytes(), &options); err != nil {
		t.Fatal(err)
	}
	if len(options) != 3 || options[0].TenantID != "tenant-a" || !options[0].Primary || !options[0].Current || options[0].Role != "operator" {
		t.Fatalf("membership options = %+v", options)
	}
	foundB := false
	for _, option := range options {
		if option.TenantID == "tenant-b" && option.Role == "admin" && !option.Primary && !option.Current {
			foundB = true
		}
	}
	if !foundB {
		t.Fatalf("missing tenant-b option: %+v", options)
	}
	w = httptest.NewRecorder()
	api.authMemberships(w, iamCtxRequest(http.MethodGet, "/api/auth/memberships", "", "alice", "admin", "tenant-b"))
	if err := json.Unmarshal(w.Body.Bytes(), &options); err != nil {
		t.Fatal(err)
	}
	if options[0].Current || !strings.Contains(w.Body.String(), `"tenant_id":"tenant-b","role":"admin","primary":false,"current":true`) {
		t.Fatalf("switched membership options = %s", w.Body.String())
	}

	// Non-local/env/API-token caller only sees the current token scope.
	w = httptest.NewRecorder()
	api.authMemberships(w, iamCtxRequest(http.MethodGet, "/api/auth/memberships", "", "env-user", "viewer", "tenant-x"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), `"tenant_id":"tenant-x"`) || !strings.Contains(w.Body.String(), `"role":"viewer"`) {
		t.Fatalf("env memberships = %d %s", w.Code, w.Body.String())
	}

	// Switch gates.
	w = httptest.NewRecorder()
	api.authSwitchTenant(w, iamCtxRequest(http.MethodGet, "/api/auth/switch-tenant", "", "alice", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET switch = %d", w.Code)
	}
	w = httptest.NewRecorder()
	req := iamCtxRequest(http.MethodPost, "/api/auth/switch-tenant", `{"tenant_id":"tenant-b"}`, "api-token:ci", "operator", "tenant-a")
	req.Header.Set("Authorization", "Bearer jn_abcdefghijklmnopqrstuv")
	api.authSwitchTenant(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "local user session") {
		t.Fatalf("api token switch = %d %s", w.Code, w.Body.String())
	}
	for _, bad := range []string{`not-json`, `{"tenant_id":""}`} {
		w = httptest.NewRecorder()
		api.authSwitchTenant(w, iamCtxRequest(http.MethodPost, "/api/auth/switch-tenant", bad, "alice", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad switch body %q = %d", bad, w.Code)
		}
	}
	w = httptest.NewRecorder()
	api.authSwitchTenant(w, iamCtxRequest(http.MethodPost, "/api/auth/switch-tenant", `{"tenant_id":"tenant-b"}`, "env-user", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "local user session") {
		t.Fatalf("env switch = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.authSwitchTenant(w, iamCtxRequest(http.MethodPost, "/api/auth/switch-tenant", `{"tenant_id":"tenant-a"}`, "disabled", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "account is not active") {
		t.Fatalf("disabled switch = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.authSwitchTenant(w, iamCtxRequest(http.MethodPost, "/api/auth/switch-tenant", `{"tenant_id":"tenant-c"}`, "alice", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "not a member of tenant") {
		t.Fatalf("non-member switch = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.authSwitchTenant(w, iamCtxRequest(http.MethodPost, "/api/auth/switch-tenant", `{"tenant_id":"tenant-d"}`, "alice", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "tenant is archived") {
		t.Fatalf("archived tenant switch = %d %s", w.Code, w.Body.String())
	}

	// Successful membership switch mints a token with target role/tenant and audits.
	w = httptest.NewRecorder()
	api.authSwitchTenant(w, iamCtxRequest(http.MethodPost, "/api/auth/switch-tenant", `{"tenant_id":"tenant-b"}`, "alice", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("switch tenant-b = %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Token    string `json:"token"`
		Role     string `json:"role"`
		Username string `json:"username"`
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Role != "admin" || resp.Username != "alice" || resp.TenantID != "tenant-b" || resp.Token == "" {
		t.Fatalf("switch response = %+v", resp)
	}
	username, role, tenant, _, err := VerifyToken(resp.Token, []byte("membership-secret"))
	if err != nil || username != "alice" || role != "admin" || tenant != "tenant-b" {
		t.Fatalf("switched token claims = %s/%s/%s err=%v", username, role, tenant, err)
	}
	w = httptest.NewRecorder()
	api.authSwitchTenant(w, iamCtxRequest(http.MethodPost, "/api/auth/switch-tenant", `{"tenant_id":"tenant-a"}`, "alice", "admin", "tenant-b"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"role":"operator"`) || !strings.Contains(w.Body.String(), `"tenant_id":"tenant-a"`) {
		t.Fatalf("switch primary = %d %s", w.Code, w.Body.String())
	}
	if len(st.audits) != 2 {
		t.Fatalf("audits = %+v", st.audits)
	}
	if st.audits[0].Action != "TENANT_SWITCH" || !strings.Contains(st.audits[0].Details, "from=tenant-a to=tenant-b role=admin") {
		t.Fatalf("switch audit = %+v", st.audits[0])
	}
}
