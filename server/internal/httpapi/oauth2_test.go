package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type oauthMockStore struct {
	store.Store
	mu      sync.Mutex
	clients map[string]*store.OAuthClient
	groups  map[string]*store.PermissionGroup
	blocked map[string]bool
	audits  []store.AuditLog
}

func newOAuthMockStore() *oauthMockStore {
	return &oauthMockStore{
		clients: map[string]*store.OAuthClient{},
		groups:  map[string]*store.PermissionGroup{},
		blocked: map[string]bool{},
	}
}

func (m *oauthMockStore) CreateOAuthClient(_ context.Context, c *store.OAuthClient) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c.CreatedAt = time.Now().UTC()
	cp := *c
	m.clients[c.ClientID] = &cp
	return nil
}

func (m *oauthMockStore) ListOAuthClients(_ context.Context, tenantID string) ([]store.OAuthClient, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.OAuthClient{}
	for _, c := range m.clients {
		if c.TenantID == tenantID {
			out = append(out, *c)
		}
	}
	return out, nil
}

func (m *oauthMockStore) GetOAuthClientByID(_ context.Context, clientID string) (*store.OAuthClient, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[clientID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	cp := *c
	return &cp, nil
}

func (m *oauthMockStore) RevokeOAuthClient(_ context.Context, tenantID, clientID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[clientID]
	if !ok || c.TenantID != tenantID || c.RevokedAt != nil {
		return false, nil
	}
	now := time.Now().UTC()
	c.RevokedAt = &now
	return true, nil
}

func (m *oauthMockStore) TouchOAuthClient(_ context.Context, clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.clients[clientID]; ok {
		now := time.Now().UTC()
		c.LastUsedAt = &now
	}
	return nil
}

func (m *oauthMockStore) GetPermissionGroup(_ context.Context, tenantID, groupID string) (*store.PermissionGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[tenantID+"|"+groupID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	cp := *g
	cp.Permissions = append([]string(nil), g.Permissions...)
	return &cp, nil
}

func (m *oauthMockStore) TenantBlocked(_ context.Context, tenantID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.blocked[tenantID], nil
}

func (m *oauthMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func oauthTokenRequest(t *testing.T, api *API, contentType, body string, basicUser, basicPass string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/oauth2/token", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	if basicUser != "" || basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	rec := httptest.NewRecorder()
	api.oauth2Token(rec, req)
	return rec
}

func TestOAuth2ClientCredentialsFlow(t *testing.T) {
	st := newOAuthMockStore()
	secret := []byte("oauth-test-jwt-secret-0123456789ab")
	api := &API{store: st, jwtSecret: secret, revoked: newRevocationCache()}
	st.groups["tenant-a|pg-1"] = &store.PermissionGroup{
		GroupID: "pg-1", TenantID: "tenant-a", Name: "CI Scoped",
		Permissions: []string{"findings:read", "fleet:write"}, DepartmentID: "dept-1",
	}
	st.groups["tenant-b|pg-other"] = &store.PermissionGroup{
		GroupID: "pg-other", TenantID: "tenant-b", Name: "Other", Permissions: []string{"findings:read"},
	}

	adminDo := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.adminOAuthClients(rec, iamCtxRequest(method, path, body, "admin", role, tenant))
		return rec
	}
	if rec := adminDo(http.MethodPost, "/api/admin/oauth-clients", `{"name":"x"}`, "operator", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("operator create = %d", rec.Code)
	}
	for _, tc := range []struct{ body, msg string }{
		{`{bad`, "invalid JSON body"},
		{`{"name":"","role":"viewer"}`, "name is required"},
		{`{"name":"bad-role","role":"owner"}`, "role must be viewer, operator or admin"},
		{`{"name":"ttl-low","role":"viewer","token_ttl_seconds":59}`, "token_ttl_seconds must be between 60 and 86400"},
		{`{"name":"ttl-high","role":"viewer","token_ttl_seconds":86401}`, "token_ttl_seconds must be between 60 and 86400"},
		{`{"name":"admin-group","role":"admin","permission_group_id":"pg-1"}`, "permission groups cannot be assigned to admin OAuth clients"},
		{`{"name":"missing-group","role":"viewer","permission_group_id":"missing"}`, "permission_group_id not found in tenant"},
		{`{"name":"cross-group","role":"viewer","permission_group_id":"pg-other"}`, "permission_group_id not found in tenant"},
	} {
		if rec := adminDo(http.MethodPost, "/api/admin/oauth-clients", tc.body, "admin", "tenant-a"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.msg) {
			t.Fatalf("validation %s = %d %s", tc.body, rec.Code, rec.Body.String())
		}
	}

	rec := adminDo(http.MethodPost, "/api/admin/oauth-clients",
		`{"name":"ci-runner","role":"operator","permission_group_id":"pg-1","token_ttl_seconds":900}`, "admin", "tenant-a")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create oauth client = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret_hash") {
		t.Fatalf("create response leaked hash: %s", rec.Body.String())
	}
	var created struct {
		ClientID          string  `json:"client_id"`
		ClientSecret      string  `json:"client_secret"`
		SecretPrefix      string  `json:"secret_prefix"`
		Name              string  `json:"name"`
		Role              string  `json:"role"`
		TenantID          string  `json:"tenant_id"`
		PermissionGroupID *string `json:"permission_group_id"`
		TokenTTLSeconds   int     `json:"token_ttl_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.ClientID, "oc_") || !strings.HasPrefix(created.ClientSecret, "jcs_") ||
		created.SecretPrefix != created.ClientSecret[:12] || created.Name != "ci-runner" || created.Role != "operator" ||
		created.TenantID != "tenant-a" || created.PermissionGroupID == nil || *created.PermissionGroupID != "pg-1" ||
		created.TokenTTLSeconds != 900 {
		t.Fatalf("created client = %+v", created)
	}
	stored := st.clients[created.ClientID]
	sum := sha256.Sum256([]byte(created.ClientSecret))
	if stored == nil || stored.SecretHash != hex.EncodeToString(sum[:]) || stored.SecretHash == created.ClientSecret {
		t.Fatalf("stored client hash = %+v", stored)
	}
	if !strings.Contains(st.audits[0].Details, "client_id="+created.ClientID) || strings.Contains(st.audits[0].Details, created.ClientSecret) {
		t.Fatalf("create audit = %+v", st.audits[0])
	}
	if rec := adminDo(http.MethodPost, "/api/admin/oauth-clients", `{"name":"CI-RUNNER","role":"viewer"}`, "admin", "tenant-a"); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate name = %d %s", rec.Code, rec.Body.String())
	}
	rec = adminDo(http.MethodGet, "/api/admin/oauth-clients", "", "admin", "tenant-a")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" || strings.Contains(rec.Body.String(), "secret_hash") || strings.Contains(rec.Body.String(), created.ClientSecret) {
		t.Fatalf("list clients = %d %s", rec.Code, rec.Body.String())
	}
	if rec := adminDo(http.MethodGet, "/api/admin/oauth-clients", "", "admin", "tenant-b"); rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("tenant-b list = %d %s", rec.Code, rec.Body.String())
	}

	// Form-encoded client_credentials exchange issues a scoped JWT.
	form := "grant_type=client_credentials&client_id=" + created.ClientID + "&client_secret=" + created.ClientSecret
	rec = oauthTokenRequest(t, api, "application/x-www-form-urlencoded", form, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("token exchange = %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("token cache headers = %v", rec.Header())
	}
	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenResp); err != nil {
		t.Fatal(err)
	}
	if tokenResp.TokenType != "Bearer" || tokenResp.ExpiresIn != 900 || tokenResp.AccessToken == "" ||
		tokenResp.Scope != "findings:read fleet:write" {
		t.Fatalf("token response = %+v", tokenResp)
	}
	claims, err := VerifyTokenPayload(tokenResp.AccessToken, secret)
	if err != nil {
		t.Fatalf("verify issued token: %v", err)
	}
	if claims.Sub != "oauth-client:ci-runner" || claims.Role != "operator" || claims.Tenant != "tenant-a" ||
		claims.PermissionGroup != "pg-1" || claims.Department != "dept-1" ||
		strings.Join(claims.Permissions, ",") != "findings:read,fleet:write" || claims.Exp-claims.Iat != 900 {
		t.Fatalf("issued claims = %+v", claims)
	}
	lastAudit := st.audits[len(st.audits)-1]
	if lastAudit.Action != "OAUTH2_TOKEN_ISSUE" || lastAudit.TenantID != "tenant-a" || lastAudit.Username != "oauth-client:ci-runner" ||
		!strings.Contains(lastAudit.Details, "client_id="+created.ClientID) {
		t.Fatalf("token audit = %+v", lastAudit)
	}

	// Issued JWT is accepted by the auth middleware with scoped permissions.
	var gotUser, gotRole, gotTenant, gotDept string
	var gotPerms map[string]bool
	mw := AuthMiddlewareWithTokens(secret, []byte("agent-secret"), false, nil, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, _ = r.Context().Value(UserContextKey).(string)
		gotRole, _ = r.Context().Value(RoleContextKey).(string)
		gotTenant, _ = r.Context().Value(TenantContextKey).(string)
		gotDept = DepartmentScopeFromContext(r.Context())
		gotPerms, _ = scopedPermissions(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/assets", nil)
	req.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
	w := httptest.NewRecorder()
	mw.ServeHTTP(w, req)
	if w.Code != http.StatusOK || gotUser != "oauth-client:ci-runner" || gotRole != "operator" || gotTenant != "tenant-a" ||
		gotDept != "dept-1" || !gotPerms["findings:read"] || !gotPerms["fleet:write"] {
		t.Fatalf("middleware context code=%d user=%q role=%q tenant=%q dept=%q perms=%v", w.Code, gotUser, gotRole, gotTenant, gotDept, gotPerms)
	}

	// HTTP Basic auth + JSON body with a requested scope subset.
	rec = oauthTokenRequest(t, api, "application/json", `{"grant_type":"client_credentials","scope":"findings:read"}`, created.ClientID, created.ClientSecret)
	if rec.Code != http.StatusOK {
		t.Fatalf("basic json token = %d %s", rec.Code, rec.Body.String())
	}
	var subsetResp struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &subsetResp)
	if subsetResp.Scope != "findings:read" {
		t.Fatalf("subset scope = %+v", subsetResp)
	}
	subsetClaims, err := VerifyTokenPayload(subsetResp.AccessToken, secret)
	if err != nil || strings.Join(subsetClaims.Permissions, ",") != "findings:read" || subsetClaims.Department != "dept-1" {
		t.Fatalf("subset claims = %+v err=%v", subsetClaims, err)
	}
	if rec := oauthTokenRequest(t, api, "application/x-www-form-urlencoded",
		"grant_type=client_credentials&client_id="+created.ClientID+"&client_secret="+created.ClientSecret+"&scope=admin:all", "", ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_scope") {
		t.Fatalf("invalid scope = %d %s", rec.Code, rec.Body.String())
	}

	// Client authentication and grant errors.
	for _, tc := range []struct {
		name     string
		body     string
		basicU   string
		basicP   string
		code     int
		contains string
	}{
		{"wrong secret", "grant_type=client_credentials&client_id=" + created.ClientID + "&client_secret=wrong", "", "", http.StatusUnauthorized, "invalid_client"},
		{"unknown client", "grant_type=client_credentials&client_id=oc_missing&client_secret=x", "", "", http.StatusUnauthorized, "invalid_client"},
		{"missing credentials", "grant_type=client_credentials", "", "", http.StatusUnauthorized, "invalid_client"},
		{"unsupported grant", "grant_type=password&client_id=" + created.ClientID + "&client_secret=" + created.ClientSecret, "", "", http.StatusBadRequest, "unsupported_grant_type"},
		{"basic wrong", "grant_type=client_credentials", created.ClientID, "wrong", http.StatusUnauthorized, "invalid_client"},
	} {
		rec := oauthTokenRequest(t, api, "application/x-www-form-urlencoded", tc.body, tc.basicU, tc.basicP)
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.contains) {
			t.Fatalf("%s = %d %s", tc.name, rec.Code, rec.Body.String())
		}
		if tc.code == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("%s missing WWW-Authenticate", tc.name)
		}
	}
	methodRec := httptest.NewRecorder()
	api.oauth2Token(methodRec, httptest.NewRequest(http.MethodGet, "/api/oauth2/token", nil))
	if methodRec.Code != http.StatusMethodNotAllowed || methodRec.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET token = %d allow=%q", methodRec.Code, methodRec.Header().Get("Allow"))
	}
	// Token endpoint is unauthenticated in the auth middleware allow-list.
	openMw := AuthMiddlewareWithTokens(secret, []byte("agent-secret"), false, nil, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	openRec := httptest.NewRecorder()
	openMw.ServeHTTP(openRec, httptest.NewRequest(http.MethodPost, "/api/oauth2/token", nil))
	if openRec.Code != http.StatusOK {
		t.Fatalf("unauthenticated token endpoint = %d", openRec.Code)
	}

	// Archived tenant and broken permission binding fail closed.
	st.blocked["tenant-a"] = true
	if rec := oauthTokenRequest(t, api, "application/x-www-form-urlencoded", form, "", ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_grant") {
		t.Fatalf("blocked tenant token = %d %s", rec.Code, rec.Body.String())
	}
	st.blocked["tenant-a"] = false
	group := st.groups["tenant-a|pg-1"]
	delete(st.groups, "tenant-a|pg-1")
	if rec := oauthTokenRequest(t, api, "application/x-www-form-urlencoded", form, "", ""); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "binding is unavailable") {
		t.Fatalf("missing group token = %d %s", rec.Code, rec.Body.String())
	}
	st.groups["tenant-a|pg-1"] = group

	// Role-based client (no permission group) issues a plain role token.
	rec = adminDo(http.MethodPost, "/api/admin/oauth-clients", `{"name":"role-client","role":"viewer","token_ttl_seconds":300}`, "admin", "tenant-a")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create role client = %d %s", rec.Code, rec.Body.String())
	}
	var roleClient struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &roleClient)
	rec = oauthTokenRequest(t, api, "application/x-www-form-urlencoded",
		"grant_type=client_credentials&client_id="+roleClient.ClientID+"&client_secret="+roleClient.ClientSecret, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("role client token = %d %s", rec.Code, rec.Body.String())
	}
	var roleResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &roleResp)
	if _, hasScope := roleResp["scope"]; hasScope || roleResp["expires_in"] != float64(300) {
		t.Fatalf("role token response = %v", roleResp)
	}
	roleClaims, err := VerifyTokenPayload(roleResp["access_token"].(string), secret)
	if err != nil || roleClaims.Role != "viewer" || roleClaims.PermissionGroup != "" || roleClaims.Tenant != "tenant-a" || roleClaims.Exp-roleClaims.Iat != 300 {
		t.Fatalf("role claims = %+v err=%v", roleClaims, err)
	}
	if rec := oauthTokenRequest(t, api, "application/x-www-form-urlencoded",
		"grant_type=client_credentials&client_id="+roleClient.ClientID+"&client_secret="+roleClient.ClientSecret+"&scope=findings:read", "", ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_scope") {
		t.Fatalf("role client scope = %d %s", rec.Code, rec.Body.String())
	}

	// Revocation is tenant-scoped and immediately blocks token exchange.
	if rec := adminDo(http.MethodDelete, "/api/admin/oauth-clients", "", "admin", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("delete missing id = %d", rec.Code)
	}
	if rec := adminDo(http.MethodDelete, "/api/admin/oauth-clients?id="+created.ClientID, "", "admin", "tenant-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d", rec.Code)
	}
	if rec := adminDo(http.MethodDelete, "/api/admin/oauth-clients?id="+created.ClientID, "", "admin", "tenant-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete client = %d %s", rec.Code, rec.Body.String())
	}
	if rec := adminDo(http.MethodDelete, "/api/admin/oauth-clients?id="+created.ClientID, "", "admin", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("second delete = %d", rec.Code)
	}
	if rec := oauthTokenRequest(t, api, "application/x-www-form-urlencoded", form, "", ""); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_client") {
		t.Fatalf("revoked client token = %d %s", rec.Code, rec.Body.String())
	}
	revokeFound := false
	for _, al := range st.audits {
		if al.Action == "IAM_OAUTH_CLIENT_REVOKE" && strings.Contains(al.Details, "client_id="+created.ClientID) {
			revokeFound = true
		}
	}
	if !revokeFound {
		t.Fatalf("missing revoke audit: %+v", st.audits)
	}
}
