package httpapi

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/oidc"
	"github.com/janus-cbom/janus/server/internal/store"
)

type oidcMockStore struct {
	handlerMockStore
	mu         sync.Mutex
	configs    map[string]oidc.Config
	states     map[string]store.OIDCAuthState
	users      map[string]*store.LocalUser
	identities map[string]string // tenant|issuer|subject -> userID
	audits     []store.AuditLog
}

func newOIDCMockStore() *oidcMockStore {
	return &oidcMockStore{
		configs:    map[string]oidc.Config{},
		states:     map[string]store.OIDCAuthState{},
		users:      map[string]*store.LocalUser{},
		identities: map[string]string{},
	}
}

func (m *oidcMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func (m *oidcMockStore) GetOIDCConfig(_ context.Context, tenantID string) (*oidc.Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	c := cfg
	c.TenantID = tenantID
	return &c, nil
}

func (m *oidcMockStore) UpdateOIDCConfig(_ context.Context, tenantID string, cfg *oidc.Config, updatedBy string) error {
	if err := oidc.ValidateConfig(*cfg); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *cfg
	c.TenantID = tenantID
	c.UpdatedBy = updatedBy
	c.UpdatedAt = time.Now()
	m.configs[tenantID] = c
	*cfg = c
	return nil
}

func (m *oidcMockStore) DeleteOIDCConfig(_ context.Context, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.configs, tenantID)
	return nil
}

func (m *oidcMockStore) CreateOIDCAuthState(_ context.Context, state *store.OIDCAuthState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[state.StateHash] = *state
	return nil
}

func (m *oidcMockStore) ConsumeOIDCAuthState(_ context.Context, stateHash string, now time.Time) (*store.OIDCAuthState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[stateHash]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	delete(m.states, stateHash)
	if !st.ExpiresAt.After(now) {
		return nil, pgx.ErrNoRows
	}
	return &st, nil
}

func (m *oidcMockStore) ProvisionOIDCUser(_ context.Context, tenantID, issuer, subject, email, displayName, role string) (*store.LocalUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "|" + issuer + "|" + subject
	if uid, ok := m.identities[key]; ok {
		u := m.users[uid]
		u.Role = role
		u.LastLoginAt = ptrTime(time.Now())
		c := *u
		return &c, nil
	}
	base := email
	if at := strings.Index(base, "@"); at > 0 {
		base = base[:at]
	}
	if base == "" {
		base = "sso"
	}
	username := base + "-sso"
	for i := 1; ; i++ {
		if _, exists := m.users[username]; !exists {
			break
		}
		username = fmt.Sprintf("%s%d", base, i)
	}
	u := &store.LocalUser{
		UserID: "u-" + username, Username: username, PasswordHash: "!sso", Role: role,
		TenantID: tenantID, Status: "active", CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	m.users[username] = u
	m.identities[key] = u.UserID
	c := *u
	return &c, nil
}

func ptrTime(t time.Time) *time.Time { return &t }

type mockOIDCIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	nonce  string
	email  string
	groups []string
	sub    string
	client string
}

func newMockOIDCIdP(t *testing.T) *mockOIDCIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &mockOIDCIdP{key: key, email: "alice@example.com", groups: []string{"janus-operators"}, sub: "sub-1", client: "janus-client"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(oidc.Discovery{
			Issuer:                idp.server.URL,
			AuthorizationEndpoint: idp.server.URL + "/authorize",
			TokenEndpoint:         idp.server.URL + "/token",
			JWKSUri:               idp.server.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("code") != "code-1" || r.PostForm.Get("client_id") != "janus-client" ||
			r.PostForm.Get("client_secret") != "secret-1" || r.PostForm.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		idp.mu.Lock()
		nonce, email, groups, sub, client := idp.nonce, idp.email, append([]string(nil), idp.groups...), idp.sub, idp.client
		idp.mu.Unlock()
		header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		payload, _ := json.Marshal(map[string]any{
			"iss": idp.server.URL, "sub": sub, "aud": client, "exp": time.Now().Add(5 * time.Minute).Unix(),
			"iat": time.Now().Unix(), "nonce": nonce, "email": email, "name": "Alice", "groups": groups,
		})
		input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
		digest := sha256.Sum256([]byte(input))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token": input + "." + base64.RawURLEncoding.EncodeToString(sig), "token_type": "Bearer",
		})
	})
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (idp *mockOIDCIdP) setNonce(n string) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.nonce = n
}

func TestOIDCLoginCallbackFlowAndJITProvisioning(t *testing.T) {
	st := newOIDCMockStore()
	idp := newMockOIDCIdP(t)
	secret := []byte("0123456789abcdef0123456789abcdef")
	api := &API{store: st, jwtSecret: secret}

	// Configure tenant-a through the admin handler; mask secret on response.
	req := iamCtxRequest(http.MethodPut, "/api/admin/oidc-config", fmt.Sprintf(
		`{"enabled":true,"issuer_url":%q,"client_id":"janus-client","client_secret":"secret-1","redirect_url":"http://127.0.0.1:8080/api/auth/oidc/callback","allowed_domains":["example.com"],"operator_group":"janus-operators","default_role":"viewer"}`,
		idp.server.URL), "admin-a", "admin", "tenant-a")
	w := httptest.NewRecorder()
	api.adminOIDCConfig(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "secret-1") || !strings.Contains(w.Body.String(), maskedSecret) {
		t.Fatalf("admin configure OIDC: %d %s", w.Code, w.Body.String())
	}
	// Tenant-b has no config.
	req = iamCtxRequest(http.MethodGet, "/api/admin/oidc-config", "", "admin-b", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.adminOIDCConfig(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("tenant-b GET oidc config: got %d, want 404", w.Code)
	}
	// Updating with masked secret preserves the stored secret.
	req = iamCtxRequest(http.MethodPut, "/api/admin/oidc-config", fmt.Sprintf(
		`{"enabled":true,"issuer_url":%q,"client_id":"janus-client","client_secret":%q,"redirect_url":"http://127.0.0.1:8080/api/auth/oidc/callback","allowed_domains":["example.com"],"operator_group":"janus-operators","default_role":"viewer"}`,
		idp.server.URL, maskedSecret), "admin-a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminOIDCConfig(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("masked secret update: %d %s", w.Code, w.Body.String())
	}
	if st.configs["tenant-a"].ClientSecret != "secret-1" {
		t.Fatalf("client secret was not preserved: %q", st.configs["tenant-a"].ClientSecret)
	}

	// Start the flow.
	loginURL := "/api/auth/oidc/login?tenant=tenant-a"
	req = httptest.NewRequest(http.MethodGet, loginURL, nil)
	w = httptest.NewRecorder()
	api.oidcLogin(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("OIDC login redirect: %d %s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	state, nonce, challenge := q.Get("state"), q.Get("nonce"), q.Get("code_challenge")
	if state == "" || nonce == "" || challenge == "" || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != "janus-client" {
		t.Fatalf("auth redirect query = %v", q)
	}
	if len(st.states) != 1 {
		t.Fatalf("expected one stored OIDC state, got %d", len(st.states))
	}
	idp.setNonce(nonce)

	// Complete the callback with the one-time state/code.
	req = httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?state="+url.QueryEscape(state)+"&code=code-1", nil)
	w = httptest.NewRecorder()
	api.oidcCallback(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("OIDC callback: %d %s", w.Code, w.Body.String())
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
	if resp.Role != "operator" || resp.TenantID != "tenant-a" || resp.Token == "" || !strings.Contains(resp.Username, "alice") {
		t.Fatalf("callback response = %+v", resp)
	}
	user, role, tenant, _, err := VerifyToken(resp.Token, secret)
	if err != nil || user != resp.Username || role != "operator" || tenant != "tenant-a" {
		t.Fatalf("issued JWT claims = %q %q %q err=%v", user, role, tenant, err)
	}
	if len(st.states) != 0 {
		t.Fatal("OIDC state was not consumed")
	}
	st.mu.Lock()
	sawSuccess := false
	for _, al := range st.audits {
		if al.Action == "LOGIN_SUCCESS" && al.TenantID == "tenant-a" && strings.Contains(al.Details, "reason=oidc") {
			sawSuccess = true
		}
	}
	st.mu.Unlock()
	if !sawSuccess {
		t.Fatalf("missing OIDC LOGIN_SUCCESS audit: %+v", st.audits)
	}

	// Replaying the consumed state fails.
	req = httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?state="+url.QueryEscape(state)+"&code=code-1", nil)
	w = httptest.NewRecorder()
	api.oidcCallback(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("replayed OIDC state: got %d, want 400", w.Code)
	}

	// Disallowed email domain is rejected before provisioning.
	idp.mu.Lock()
	idp.email = "mallory@evil.example"
	idp.mu.Unlock()
	req = httptest.NewRequest(http.MethodGet, loginURL, nil)
	w = httptest.NewRecorder()
	api.oidcLogin(w, req)
	loc, _ = url.Parse(w.Header().Get("Location"))
	if loc == nil {
		t.Fatalf("second OIDC login failed: %d %s", w.Code, w.Body.String())
	}
	idp.setNonce(loc.Query().Get("nonce"))
	req = httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?state="+url.QueryEscape(loc.Query().Get("state"))+"&code=code-1", nil)
	w = httptest.NewRecorder()
	api.oidcCallback(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("disallowed domain: got %d, want 403 (%s)", w.Code, w.Body.String())
	}

	// Unknown tenant login fails closed.
	req = httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login?tenant=tenant-b", nil)
	w = httptest.NewRecorder()
	api.oidcLogin(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown tenant OIDC login: got %d, want 404", w.Code)
	}
}
