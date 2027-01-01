package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/ldapdir"
	"github.com/janus-cbom/janus/server/internal/store"
)

type ldapMockStore struct {
	*iamMockStore
	configs  map[string]*store.TenantLDAPConfig
	profiles map[string]*store.LDAPUserProfile
}

func newLDAPMockStore() *ldapMockStore {
	return &ldapMockStore{
		iamMockStore: newIAMMockStore(),
		configs:      map[string]*store.TenantLDAPConfig{},
		profiles:     map[string]*store.LDAPUserProfile{},
	}
}

func cloneLDAPConfig(c *store.TenantLDAPConfig) *store.TenantLDAPConfig {
	if c == nil {
		return nil
	}
	copied := *c
	if c.LastSyncAt != nil {
		t := *c.LastSyncAt
		copied.LastSyncAt = &t
	}
	mappings := map[string]string{}
	for k, v := range c.GroupRoleMappings {
		mappings[k] = v
	}
	copied.GroupRoleMappings = mappings
	return &copied
}

func cloneLDAPProfile(p *store.LDAPUserProfile) *store.LDAPUserProfile {
	if p == nil {
		return nil
	}
	copied := *p
	copied.Groups = append([]string(nil), p.Groups...)
	return &copied
}

func (m *ldapMockStore) GetTenantLDAPConfig(_ context.Context, tenantID string) (*store.TenantLDAPConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return cloneLDAPConfig(cfg), nil
}

func (m *ldapMockStore) UpsertTenantLDAPConfig(_ context.Context, c *store.TenantLDAPConfig) (*store.TenantLDAPConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	updated := *c
	updated.UpdatedAt = time.Now().UTC()
	if existing, ok := m.configs[c.TenantID]; ok {
		updated.LastSyncAt = existing.LastSyncAt
		updated.LastSyncStatus = existing.LastSyncStatus
		updated.LastSyncError = existing.LastSyncError
		updated.LastSyncCreated = existing.LastSyncCreated
		updated.LastSyncUpdated = existing.LastSyncUpdated
		updated.LastSyncDisabled = existing.LastSyncDisabled
		updated.LastSyncSkipped = existing.LastSyncSkipped
		updated.LastSyncSeen = existing.LastSyncSeen
	}
	m.configs[c.TenantID] = cloneLDAPConfig(&updated)
	return cloneLDAPConfig(&updated), nil
}

func (m *ldapMockStore) DeleteTenantLDAPConfig(_ context.Context, tenantID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.configs[tenantID]; !ok {
		return false, nil
	}
	delete(m.configs, tenantID)
	return true, nil
}

func (m *ldapMockStore) RecordTenantLDAPSync(_ context.Context, tenantID, status, errMsg string, created, updated, disabled, skipped, seen int, syncedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil
	}
	t := syncedAt
	cfg.LastSyncAt = &t
	cfg.LastSyncStatus = status
	cfg.LastSyncError = errMsg
	cfg.LastSyncCreated = created
	cfg.LastSyncUpdated = updated
	cfg.LastSyncDisabled = disabled
	cfg.LastSyncSkipped = skipped
	cfg.LastSyncSeen = seen
	return nil
}

func (m *ldapMockStore) UpsertLDAPUser(_ context.Context, tenantID string, profile *store.LDAPUserProfile, role string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	created := false
	existing, ok := m.users[profile.Username]
	if !ok {
		m.users[profile.Username] = &store.LocalUser{
			UserID: "user-" + profile.Username, Username: profile.Username, PasswordHash: "!ldap",
			Role: role, TenantID: tenantID, Status: "active", CreatedAt: now, UpdatedAt: now,
		}
		created = true
	} else {
		if existing.TenantID != tenantID {
			return false, store.ErrLDAPLocalConflict
		}
		storedProfile, hasProfile := m.profiles[profile.Username]
		if !hasProfile || storedProfile.TenantID != tenantID {
			return false, store.ErrLDAPLocalConflict
		}
		existing.Role = role
		existing.UpdatedAt = now
	}
	copied := *profile
	copied.TenantID = tenantID
	copied.Groups = append([]string(nil), profile.Groups...)
	copied.UpdatedAt = now
	m.profiles[profile.Username] = &copied
	return created, nil
}

func (m *ldapMockStore) DisableLDAPUsersNotIn(_ context.Context, tenantID string, keep []string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keepSet := map[string]bool{}
	for _, username := range keep {
		keepSet[username] = true
	}
	disabled := []string{}
	for username, user := range m.users {
		if user.TenantID != tenantID || user.Status == "disabled" {
			continue
		}
		profile, ok := m.profiles[username]
		if !ok || profile.TenantID != tenantID || keepSet[username] {
			continue
		}
		user.Status = "disabled"
		user.UpdatedAt = time.Now().UTC()
		disabled = append(disabled, username)
	}
	sort.Strings(disabled)
	return disabled, nil
}

type fakeLDAPDirectory struct {
	authFn         func(ctx context.Context, cfg ldapdir.Config, username, password string) (*ldapdir.Entry, error)
	listFn         func(ctx context.Context, cfg ldapdir.Config) ([]ldapdir.Entry, error)
	lastAuthConfig ldapdir.Config
	lastListConfig ldapdir.Config
	authCalls      int
	listCalls      int
}

func (f *fakeLDAPDirectory) Authenticate(ctx context.Context, cfg ldapdir.Config, username, password string) (*ldapdir.Entry, error) {
	f.authCalls++
	f.lastAuthConfig = cfg
	if f.authFn == nil {
		return nil, ldapdir.ErrInvalidCredentials
	}
	return f.authFn(ctx, cfg, username, password)
}

func (f *fakeLDAPDirectory) ListUsers(ctx context.Context, cfg ldapdir.Config) ([]ldapdir.Entry, error) {
	f.listCalls++
	f.lastListConfig = cfg
	if f.listFn == nil {
		return nil, errors.New("no list function")
	}
	return f.listFn(ctx, cfg)
}

func ldapTestAPI(st store.Store, fake *fakeLDAPDirectory) *API {
	return &API{
		store: st, revoked: newRevocationCache(), ldapClient: fake,
		cfg:       config.Config{CommandSigningKey: []byte("ldap-handler-test-signing-key-0123456789")},
		jwtSecret: []byte("ldap-handler-test-jwt-secret-0123456789"),
	}
}

func lastLDAPAudit(st *ldapMockStore) store.AuditLog {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.audit) == 0 {
		return store.AuditLog{}
	}
	return st.audit[len(st.audit)-1]
}

func TestLDAPConfigValidationMaskingPreserveAndDelete(t *testing.T) {
	st := newLDAPMockStore()
	fake := &fakeLDAPDirectory{}
	api := ldapTestAPI(st, fake)
	bindPassword := strings.Join([]string{"ldap", "bind", "password", "123"}, "-")

	w := httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodGet, "/api/admin/ldap-config", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) || strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Fatalf("initial LDAP GET = %d %s", w.Code, w.Body.String())
	}
	for _, bad := range []string{
		`not-json`,
		`{"enabled":true,"url":"","base_dn":"dc=example"}`,
		`{"enabled":true,"url":"ldap://ldap.example.com","base_dn":"dc=example"}`,
		`{"enabled":true,"url":"ldaps://ldap.example.com","start_tls":true,"base_dn":"dc=example"}`,
		`{"enabled":true,"url":"http://ldap.example.com","base_dn":"dc=example"}`,
		`{"enabled":true,"url":"ldaps://ldap.example.com","base_dn":""}`,
		`{"enabled":true,"url":"ldaps://ldap.example.com","base_dn":"dc=example","user_filter":"(uid=admin)"}`,
		`{"enabled":true,"url":"ldaps://ldap.example.com","base_dn":"dc=example","username_attribute":"bad attr"}`,
		`{"enabled":true,"url":"ldaps://ldap.example.com","base_dn":"dc=example","default_role":"owner"}`,
		`{"enabled":true,"url":"ldaps://ldap.example.com","base_dn":"dc=example","group_role_mappings":{"admins":"owner"}}`,
		`{"enabled":true,"url":"ldaps://ldap.example.com","base_dn":"dc=example","bind_dn":"cn=svc,dc=example"}`,
	} {
		w = httptest.NewRecorder()
		api.adminLDAPConfig(w, iamCtxRequest(http.MethodPut, "/api/admin/ldap-config", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad LDAP config %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	putBody := fmt.Sprintf(`{
      "enabled":true,"url":"ldap://127.0.0.1:389","start_tls":false,
      "bind_dn":"cn=svc,dc=example,dc=com","bind_password":"%s",
      "base_dn":"dc=example,dc=com","user_filter":"(uid={username})",
      "username_attribute":"uid","email_attribute":"mail","display_name_attribute":"cn","group_attribute":"memberOf",
      "default_role":"viewer",
      "group_role_mappings":{"CN=SOC Admins,OU=Groups,DC=example,DC=com":"admin","Platform":"operator"}
    }`, bindPassword)
	w = httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodPut, "/api/admin/ldap-config", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save LDAP config = %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `"configured":true`) || !strings.Contains(body, `"enabled":true`) ||
		!strings.Contains(body, `"bind_password_configured":true`) ||
		!strings.Contains(body, `"CN=SOC Admins,OU=Groups,DC=example,DC=com":"admin"`) {
		t.Fatalf("saved LDAP view = %s", body)
	}
	if strings.Contains(body, bindPassword) || strings.Contains(body, "ciphertext") {
		t.Fatalf("LDAP config response leaked password material: %s", body)
	}
	stored := st.configs["tenant-a"]
	if stored == nil || !strings.HasPrefix(stored.BindPasswordCiphertext, "v1:") ||
		stored.BindPasswordCiphertext == bindPassword || stored.BindDN != "cn=svc,dc=example,dc=com" {
		t.Fatalf("stored LDAP config = %+v", stored)
	}
	audit := lastLDAPAudit(st)
	if audit.Action != "LDAP_CONFIG_UPDATE" || !strings.Contains(audit.Details, "password_configured=true") ||
		!strings.Contains(audit.Details, "role_mappings=2") || strings.Contains(audit.Details, bindPassword) {
		t.Fatalf("LDAP config audit = %+v", audit)
	}
	oldCipher := stored.BindPasswordCiphertext
	w = httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodPut, "/api/admin/ldap-config",
		`{"enabled":true,"url":"ldap://127.0.0.1:389","bind_dn":"cn=svc,dc=example,dc=com","bind_password":"","base_dn":"dc=example,dc=com"}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].BindPasswordCiphertext != oldCipher {
		t.Fatalf("preserve LDAP bind password = %d %s stored=%+v", w.Code, w.Body.String(), st.configs["tenant-a"])
	}
	w = httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodGet, "/api/admin/ldap-config", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":true`) ||
		!strings.Contains(w.Body.String(), `"bind_password":"`+maskedSecret+`"`) {
		t.Fatalf("masked LDAP GET = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodDelete, "/api/admin/ldap-config", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete LDAP config = %d %s", w.Code, w.Body.String())
	}
	if last := lastLDAPAudit(st); last.Action != "LDAP_CONFIG_DELETE" {
		t.Fatalf("LDAP delete audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodDelete, "/api/admin/ldap-config", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second LDAP delete = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodPost, "/api/admin/ldap-config", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST admin LDAP = %d", w.Code)
	}
}

func TestLDAPLoginProvisioningRoleMappingAndErrors(t *testing.T) {
	st := newLDAPMockStore()
	fake := &fakeLDAPDirectory{}
	api := ldapTestAPI(st, fake)
	bindPassword := strings.Join([]string{"ldap", "login", "bind", "123"}, "-")
	putBody := fmt.Sprintf(`{"enabled":true,"url":"ldap://127.0.0.1:389","bind_dn":"cn=svc,dc=example,dc=com","bind_password":"%s","base_dn":"dc=example,dc=com","group_role_mappings":{"CN=SOC Admins,OU=Groups,DC=example,DC=com":"admin","Platform":"operator"}}`, bindPassword)
	w := httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodPut, "/api/admin/ldap-config", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save LDAP config = %d %s", w.Code, w.Body.String())
	}

	loginReq := func(tenant, username, password string) *http.Request {
		payload, _ := json.Marshal(map[string]string{"tenant": tenant, "username": username, "password": password})
		return httptest.NewRequest(http.MethodPost, "/api/auth/ldap/login", strings.NewReader(string(payload)))
	}
	// Unconfigured and disabled tenants.
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-b", "alice", "pw"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unconfigured LDAP login = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodPut, "/api/admin/ldap-config", `{"enabled":false}`, "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK {
		t.Fatalf("save disabled LDAP config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-b", "alice", "pw"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("disabled LDAP login = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-a", "", "pw"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing username LDAP login = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, httptest.NewRequest(http.MethodGet, "/api/auth/ldap/login", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET LDAP login = %d", w.Code)
	}

	// Directory failures map to 401/502 and audit reasons.
	fake.authFn = func(ctx context.Context, cfg ldapdir.Config, username, password string) (*ldapdir.Entry, error) {
		if cfg.BindPassword != bindPassword || cfg.BindDN != "cn=svc,dc=example,dc=com" {
			return nil, errors.New("bind config mismatch")
		}
		return nil, ldapdir.ErrInvalidCredentials
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-a", "alice", "wrong"))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid username or password") {
		t.Fatalf("invalid LDAP login = %d %s", w.Code, w.Body.String())
	}
	if audit := lastLDAPAudit(st); audit.Action != "LOGIN_FAILED" || !strings.Contains(audit.Details, "reason=ldap_invalid") || audit.TenantID != "tenant-a" {
		t.Fatalf("invalid LDAP login audit = %+v", audit)
	}
	fake.authFn = func(context.Context, ldapdir.Config, string, string) (*ldapdir.Entry, error) {
		return nil, errors.New("dial refused")
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-a", "alice", "pw"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "LDAP directory unavailable") {
		t.Fatalf("LDAP unavailable login = %d %s", w.Code, w.Body.String())
	}
	if audit := lastLDAPAudit(st); audit.Action != "LOGIN_FAILED" || !strings.Contains(audit.Details, "reason=ldap_unavailable") {
		t.Fatalf("LDAP unavailable audit = %+v", audit)
	}

	// Successful login JIT-provisions an LDAP user and maps admin role.
	fake.authFn = func(_ context.Context, cfg ldapdir.Config, username, password string) (*ldapdir.Entry, error) {
		if username != "alice" || password != "user-pass" {
			return nil, ldapdir.ErrInvalidCredentials
		}
		return &ldapdir.Entry{
			Username: "alice", Email: "alice@example.com", DisplayName: "Alice Smith",
			DN:     "CN=Alice,OU=People,DC=example,DC=com",
			Groups: []string{"CN=SOC Admins,OU=Groups,DC=example,DC=com", "Platform"},
		}, nil
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-a", "alice", "user-pass"))
	if w.Code != http.StatusOK {
		t.Fatalf("LDAP login = %d %s", w.Code, w.Body.String())
	}
	if fake.lastAuthConfig.BindPassword != bindPassword || fake.lastAuthConfig.URL != "ldap://127.0.0.1:389" {
		t.Fatalf("LDAP auth cfg = %+v", fake.lastAuthConfig)
	}
	var loginResp LoginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &loginResp); err != nil {
		t.Fatal(err)
	}
	if loginResp.Role != "admin" || loginResp.Token == "" {
		t.Fatalf("LDAP login response = %+v", loginResp)
	}
	payload, err := VerifyTokenPayload(loginResp.Token, api.jwtSecret)
	if err != nil || payload.Sub != "alice" || payload.Role != "admin" || payload.Tenant != "tenant-a" {
		t.Fatalf("LDAP login JWT payload = %+v err=%v", payload, err)
	}
	local, err := st.GetLocalUser(context.Background(), "alice")
	if err != nil || local.Role != "admin" || local.PasswordHash != "!ldap" || local.Status != "active" || local.TenantID != "tenant-a" {
		t.Fatalf("provisioned LDAP local user = %+v err=%v", local, err)
	}
	profile := st.profiles["alice"]
	if profile == nil || profile.Email != "alice@example.com" || profile.DisplayName != "Alice Smith" ||
		len(profile.Groups) != 2 || profile.DirectoryDN != "CN=Alice,OU=People,DC=example,DC=com" {
		t.Fatalf("LDAP profile = %+v", profile)
	}
	if audit := lastLDAPAudit(st); audit.Action != "LOGIN_SUCCESS" || !strings.Contains(audit.Details, "reason=ldap") {
		t.Fatalf("LDAP login success audit = %+v", audit)
	}
	// Group change on next login updates role to operator; empty groups fall back to viewer.
	fake.authFn = func(context.Context, ldapdir.Config, string, string) (*ldapdir.Entry, error) {
		return &ldapdir.Entry{Username: "alice", DN: "CN=Alice,OU=People,DC=example,DC=com", Groups: []string{"Platform"}}, nil
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-a", "alice", "user-pass"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"role":"operator"`) {
		t.Fatalf("LDAP login role update = %d %s", w.Code, w.Body.String())
	}
	fake.authFn = func(context.Context, ldapdir.Config, string, string) (*ldapdir.Entry, error) {
		return &ldapdir.Entry{Username: "alice", DN: "CN=Alice,OU=People,DC=example,DC=com"}, nil
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-a", "alice", "user-pass"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"role":"viewer"`) {
		t.Fatalf("LDAP login default role = %d %s", w.Code, w.Body.String())
	}

	// Invalid username record from directory.
	fake.authFn = func(context.Context, ldapdir.Config, string, string) (*ldapdir.Entry, error) {
		return &ldapdir.Entry{Username: "bad user", DN: "CN=Bad"}, nil
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-a", "alice", "pw"))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid LDAP user record") {
		t.Fatalf("invalid record LDAP login = %d %s", w.Code, w.Body.String())
	}

	// Local-account collision is rejected without overwriting the local user.
	if err := st.UpsertLocalUser(context.Background(), &store.LocalUser{
		Username: "bob", PasswordHash: "local-bcrypt-hash", Role: "viewer", TenantID: "tenant-a", Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	fake.authFn = func(context.Context, ldapdir.Config, string, string) (*ldapdir.Entry, error) {
		return &ldapdir.Entry{Username: "bob", DN: "CN=Bob,DC=example,DC=com"}, nil
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-a", "bob", "pw"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "conflicts with a local account") {
		t.Fatalf("local conflict LDAP login = %d %s", w.Code, w.Body.String())
	}
	bob, _ := st.GetLocalUser(context.Background(), "bob")
	if bob.PasswordHash != "local-bcrypt-hash" || bob.Role != "viewer" {
		t.Fatalf("local user mutated by LDAP login: %+v", bob)
	}
	if audit := lastLDAPAudit(st); audit.Action != "LOGIN_FAILED" || !strings.Contains(audit.Details, "reason=ldap_local_conflict") {
		t.Fatalf("local conflict audit = %+v", audit)
	}

	// Disabled LDAP accounts cannot log in.
	st.mu.Lock()
	st.users["alice"].Status = "disabled"
	st.mu.Unlock()
	fake.authFn = func(context.Context, ldapdir.Config, string, string) (*ldapdir.Entry, error) {
		return &ldapdir.Entry{Username: "alice", DN: "CN=Alice,OU=People,DC=example,DC=com"}, nil
	}
	w = httptest.NewRecorder()
	api.ldapLogin(w, loginReq("tenant-a", "alice", "user-pass"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "account is not active") {
		t.Fatalf("disabled LDAP login = %d %s", w.Code, w.Body.String())
	}
	if audit := lastLDAPAudit(st); audit.Action != "LOGIN_FAILED" || !strings.Contains(audit.Details, "reason=account_disabled") {
		t.Fatalf("disabled LDAP audit = %+v", audit)
	}
}

func TestLDAPDirectorySyncProvisionUpdateDisableAndTenantIsolation(t *testing.T) {
	st := newLDAPMockStore()
	fake := &fakeLDAPDirectory{}
	api := ldapTestAPI(st, fake)
	bindPassword := strings.Join([]string{"ldap", "sync", "bind", "123"}, "-")
	putBody := fmt.Sprintf(`{"enabled":true,"url":"ldap://127.0.0.1:389","bind_dn":"cn=svc,dc=example,dc=com","bind_password":"%s","base_dn":"dc=example,dc=com","group_role_mappings":{"CN=SOC Admins,OU=Groups,DC=example,DC=com":"admin","Platform":"operator"}}`, bindPassword)
	w := httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodPut, "/api/admin/ldap-config", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save LDAP config = %d %s", w.Code, w.Body.String())
	}
	if err := st.UpsertLocalUser(context.Background(), &store.LocalUser{
		Username: "localuser", PasswordHash: "local-hash", Role: "viewer", TenantID: "tenant-a", Status: "active",
	}); err != nil {
		t.Fatal(err)
	}

	fake.listFn = func(context.Context, ldapdir.Config) ([]ldapdir.Entry, error) {
		return []ldapdir.Entry{
			{Username: "alice", Email: "alice@example.com", DisplayName: "Alice", DN: "CN=Alice,DC=example,DC=com", Groups: []string{"CN=SOC Admins,OU=Groups,DC=example,DC=com"}},
			{Username: "bob", Email: "bob@example.com", DisplayName: "Bob", DN: "CN=Bob,DC=example,DC=com", Groups: []string{"Platform"}},
			{Username: "localuser", DN: "CN=Local,DC=example,DC=com"},
			{Username: "bad user", DN: "CN=Bad,DC=example,DC=com"},
		}, nil
	}
	w = httptest.NewRecorder()
	api.adminLDAPSync(w, iamCtxRequest(http.MethodPost, "/api/admin/ldap/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("first LDAP sync = %d %s", w.Code, w.Body.String())
	}
	var syncResp struct {
		Status   string `json:"status"`
		Provider string `json:"provider"`
		Seen     int    `json:"seen"`
		Created  int    `json:"created"`
		Updated  int    `json:"updated"`
		Disabled int    `json:"disabled"`
		Skipped  int    `json:"skipped"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Status != "synced" || syncResp.Provider != "ldap" || syncResp.Seen != 3 ||
		syncResp.Created != 2 || syncResp.Updated != 0 || syncResp.Disabled != 0 || syncResp.Skipped != 2 {
		t.Fatalf("first LDAP sync response = %+v", syncResp)
	}
	if fake.lastListConfig.BindPassword != bindPassword || fake.listCalls != 1 {
		t.Fatalf("LDAP list config calls=%d cfg=%+v", fake.listCalls, fake.lastListConfig)
	}
	alice, _ := st.GetLocalUser(context.Background(), "alice")
	bob, _ := st.GetLocalUser(context.Background(), "bob")
	localUser, _ := st.GetLocalUser(context.Background(), "localuser")
	if alice == nil || alice.Role != "admin" || alice.PasswordHash != "!ldap" ||
		bob == nil || bob.Role != "operator" || bob.PasswordHash != "!ldap" ||
		localUser == nil || localUser.Role != "viewer" || localUser.PasswordHash != "local-hash" {
		t.Fatalf("synced users alice=%+v bob=%+v local=%+v", alice, bob, localUser)
	}
	if st.profiles["alice"] == nil || st.profiles["alice"].Email != "alice@example.com" || st.profiles["localuser"] != nil {
		t.Fatalf("synced profiles = %+v", st.profiles)
	}
	cfgNow := st.configs["tenant-a"]
	if cfgNow.LastSyncStatus != "synced" || cfgNow.LastSyncSeen != 3 || cfgNow.LastSyncCreated != 2 ||
		cfgNow.LastSyncSkipped != 2 || cfgNow.LastSyncAt == nil {
		t.Fatalf("LDAP sync metadata = %+v", cfgNow)
	}
	if audit := lastLDAPAudit(st); audit.Action != "LDAP_SYNC" || !strings.Contains(audit.Details, "success=true") ||
		!strings.Contains(audit.Details, "created=2") || !strings.Contains(audit.Details, "skipped=2") {
		t.Fatalf("LDAP sync audit = %+v", audit)
	}

	// Mint a session for bob, then sync without bob: deactivates + revokes.
	bobToken, err := GenerateToken("bob", "operator", "tenant-a", api.jwtSecret)
	if err != nil {
		t.Fatal(err)
	}
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	chain := AuthMiddlewareWithTokens(api.jwtSecret, api.jwtSecret, false, api.revoked.beforeCtx, nil, nil)(okHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/assets", nil)
	req.Header.Set("Authorization", "Bearer "+bobToken)
	w = httptest.NewRecorder()
	chain.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("pre-sync bob token = %d %s", w.Code, w.Body.String())
	}

	fake.listFn = func(context.Context, ldapdir.Config) ([]ldapdir.Entry, error) {
		return []ldapdir.Entry{
			{Username: "alice", Email: "alice2@example.com", DisplayName: "Alice", DN: "CN=Alice,DC=example,DC=com", Groups: []string{"Platform"}},
			{Username: "bad user", DN: "CN=Bad,DC=example,DC=com"},
		}, nil
	}
	w = httptest.NewRecorder()
	api.adminLDAPSync(w, iamCtxRequest(http.MethodPost, "/api/admin/ldap/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("second LDAP sync = %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Seen != 1 || syncResp.Created != 0 || syncResp.Updated != 1 || syncResp.Disabled != 1 || syncResp.Skipped != 1 {
		t.Fatalf("second LDAP sync response = %+v", syncResp)
	}
	alice, _ = st.GetLocalUser(context.Background(), "alice")
	bob, _ = st.GetLocalUser(context.Background(), "bob")
	localUser, _ = st.GetLocalUser(context.Background(), "localuser")
	if alice.Role != "operator" || bob.Status != "disabled" || localUser.Status != "active" {
		t.Fatalf("users after second sync alice=%+v bob=%+v local=%+v", alice, bob, localUser)
	}
	if st.profiles["alice"].Email != "alice2@example.com" {
		t.Fatalf("alice profile not refreshed: %+v", st.profiles["alice"])
	}
	// Existing bob JWT is rejected after deprovisioning revoked sessions.
	req = httptest.NewRequest(http.MethodGet, "/api/assets", nil)
	req.Header.Set("Authorization", "Bearer "+bobToken)
	w = httptest.NewRecorder()
	chain.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("post-sync bob token = %d %s, want 401", w.Code, w.Body.String())
	}

	// Directory list failure records error metadata/audit and returns 502.
	fake.listFn = func(context.Context, ldapdir.Config) ([]ldapdir.Entry, error) {
		return nil, errors.New("dial tcp failed")
	}
	w = httptest.NewRecorder()
	api.adminLDAPSync(w, iamCtxRequest(http.MethodPost, "/api/admin/ldap/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "LDAP sync failed") {
		t.Fatalf("failed LDAP sync = %d %s", w.Code, w.Body.String())
	}
	cfgNow = st.configs["tenant-a"]
	if cfgNow.LastSyncStatus != "error" || !strings.Contains(cfgNow.LastSyncError, "ldap list failed: dial tcp failed") {
		t.Fatalf("failed LDAP sync metadata = %+v", cfgNow)
	}
	if audit := lastLDAPAudit(st); audit.Action != "LDAP_SYNC" || !strings.Contains(audit.Details, "success=false") {
		t.Fatalf("failed LDAP sync audit = %+v", audit)
	}
	if aliceNow, _ := st.GetLocalUser(context.Background(), "alice"); aliceNow == nil || aliceNow.Status != "active" {
		t.Fatalf("alice changed by failed sync: %+v", aliceNow)
	}

	// Unconfigured/disabled tenants, method gate and disabled config sync.
	w = httptest.NewRecorder()
	api.adminLDAPSync(w, iamCtxRequest(http.MethodPost, "/api/admin/ldap/sync", "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("tenant-b LDAP sync = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminLDAPConfig(w, iamCtxRequest(http.MethodPut, "/api/admin/ldap-config", `{"enabled":false}`, "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK {
		t.Fatalf("save disabled tenant-b LDAP = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminLDAPSync(w, iamCtxRequest(http.MethodPost, "/api/admin/ldap/sync", "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not enabled") {
		t.Fatalf("disabled tenant-b LDAP sync = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminLDAPSync(w, iamCtxRequest(http.MethodGet, "/api/admin/ldap/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET LDAP sync = %d", w.Code)
	}
}
