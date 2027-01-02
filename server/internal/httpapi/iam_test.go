package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/totp"
)

type iamMockStore struct {
	handlerMockStore
	mu           sync.Mutex
	users        map[string]*store.LocalUser
	tokensByHash map[string]*store.APIToken
	tokensByID   map[string]*store.APIToken
	audit        []store.AuditLog
	overrideHash []byte
	overrideTime time.Time
}

func newIAMMockStore() *iamMockStore {
	return &iamMockStore{
		users:        map[string]*store.LocalUser{},
		tokensByHash: map[string]*store.APIToken{},
		tokensByID:   map[string]*store.APIToken{},
	}
}

func cloneLocalUser(u *store.LocalUser) *store.LocalUser {
	c := *u
	if u.LockedUntil != nil {
		t := *u.LockedUntil
		c.LockedUntil = &t
	}
	if u.LastLoginAt != nil {
		t := *u.LastLoginAt
		c.LastLoginAt = &t
	}
	return &c
}

func (m *iamMockStore) GetLocalUser(_ context.Context, username string) (*store.LocalUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[username]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return cloneLocalUser(u), nil
}

func (m *iamMockStore) UpsertLocalUser(_ context.Context, u *store.LocalUser) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	existing, ok := m.users[u.Username]
	if !ok {
		if u.UserID == "" {
			u.UserID = "user-" + u.Username
		}
		u.CreatedAt = now
		stored := cloneLocalUser(u)
		m.users[u.Username] = stored
		u.UpdatedAt = now
		stored.UpdatedAt = now
		return nil
	}
	if u.UserID == "" {
		u.UserID = existing.UserID
	}
	updated := cloneLocalUser(u)
	updated.UserID = existing.UserID
	updated.CreatedAt = existing.CreatedAt
	updated.MFASecret = existing.MFASecret
	updated.MFAEnabled = existing.MFAEnabled
	updated.FailedAttempts = existing.FailedAttempts
	updated.LockedUntil = existing.LockedUntil
	updated.LastLoginAt = existing.LastLoginAt
	if existing.PasswordHash != u.PasswordHash {
		updated.FailedAttempts = 0
		updated.LockedUntil = nil
	}
	updated.UpdatedAt = now
	m.users[u.Username] = updated
	u.CreatedAt = existing.CreatedAt
	u.UpdatedAt = now
	return nil
}

func (m *iamMockStore) SetLocalUserMFA(_ context.Context, username, secret string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[username]
	if !ok {
		return pgx.ErrNoRows
	}
	u.MFASecret = secret
	u.MFAEnabled = enabled
	u.UpdatedAt = time.Now()
	return nil
}

func (m *iamMockStore) DeleteLocalUser(_ context.Context, username string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.users, username)
	return nil
}

func (m *iamMockStore) ListLocalUsers(_ context.Context, tenantID string) ([]store.LocalUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.LocalUser{}
	for _, u := range m.users {
		if u.TenantID == tenantID {
			out = append(out, *cloneLocalUser(u))
		}
	}
	return out, nil
}

func (m *iamMockStore) RecordLoginFailure(_ context.Context, username string, maxAttempts int, lockDuration time.Duration) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[username]
	if !ok {
		return time.Time{}, nil
	}
	u.FailedAttempts++
	if u.FailedAttempts >= maxAttempts {
		until := time.Now().Add(lockDuration)
		u.LockedUntil = &until
		return until, nil
	}
	return time.Time{}, nil
}

func (m *iamMockStore) RecordLoginSuccess(_ context.Context, username string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[username]; ok {
		now := time.Now()
		u.FailedAttempts = 0
		u.LockedUntil = nil
		u.LastLoginAt = &now
	}
	return nil
}

func (m *iamMockStore) CreateAPIToken(_ context.Context, t *store.APIToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t.CreatedAt = time.Now()
	stored := *t
	m.tokensByHash[t.TokenHash] = &stored
	m.tokensByID[t.TokenID] = &stored
	return nil
}

func (m *iamMockStore) GetAPITokenByHash(_ context.Context, tokenHash string) (*store.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokensByHash[tokenHash]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	c := *t
	return &c, nil
}

func (m *iamMockStore) ListAPITokens(_ context.Context, tenantID string) ([]store.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.APIToken{}
	seen := map[string]bool{}
	for _, tok := range m.tokensByID {
		if tok.TenantID == tenantID && !seen[tok.TokenID] {
			seen[tok.TokenID] = true
			out = append(out, *tok)
		}
	}
	return out, nil
}

func (m *iamMockStore) RevokeAPIToken(_ context.Context, tokenID, tenantID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokensByID[tokenID]
	if !ok || tok.TenantID != tenantID || tok.RevokedAt != nil {
		return false, nil
	}
	now := time.Now()
	tok.RevokedAt = &now
	return true, nil
}

func (m *iamMockStore) UpdateAPITokenRateLimit(_ context.Context, tenantID, tokenID string, limit int) (*store.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokensByID[tokenID]
	if !ok || tok.TenantID != tenantID || tok.RevokedAt != nil {
		return nil, pgx.ErrNoRows
	}
	tok.RateLimitPerMinute = limit
	cp := *tok
	return &cp, nil
}

func (m *iamMockStore) TouchAPIToken(_ context.Context, tokenID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tok, ok := m.tokensByID[tokenID]; ok {
		now := time.Now()
		tok.LastUsedAt = &now
	}
	return nil
}

func (m *iamMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audit = append(m.audit, *al)
	return nil
}

func (m *iamMockStore) GetCredentialOverride(_ context.Context, _ string) ([]byte, time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.overrideHash == nil {
		return nil, time.Time{}, false, nil
	}
	return append([]byte(nil), m.overrideHash...), m.overrideTime, true, nil
}

func (m *iamMockStore) SetCredentialOverride(_ context.Context, _ string, hash []byte) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.overrideHash = append([]byte(nil), hash...)
	m.overrideTime = time.Now()
	return m.overrideTime, nil
}

func (m *iamMockStore) auditActions() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.audit))
	for _, a := range m.audit {
		out = append(out, a.Action)
	}
	return out
}

func iamCtxRequest(method, path, body, user, role, tenant string) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	ctx := context.WithValue(req.Context(), UserContextKey, user)
	ctx = context.WithValue(ctx, RoleContextKey, role)
	ctx = context.WithValue(ctx, TenantContextKey, tenant)
	return req.WithContext(ctx)
}

func TestLocalUserLoginLockoutAndMFA(t *testing.T) {
	st := newIAMMockStore()
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-battery"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	st.users["alice"] = &store.LocalUser{
		UserID: "u-alice", Username: "alice", PasswordHash: string(hash),
		Role: "operator", TenantID: "tenant-a", Status: "active",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	h := LoginHandler(secret, false, nil, st)

	// Wrong password locks the account after 5 attempts.
	for i := 0; i < 5; i++ {
		w := httptest.NewRecorder()
		h(w, loginReq(`{"username":"alice","password":"wrong-password"}`))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401 (%s)", i+1, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	h(w, loginReq(`{"username":"alice","password":"correct-horse-battery"}`))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("locked login: got %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("locked login should set Retry-After")
	}

	// Simulate lock expiry.
	st.users["alice"].LockedUntil = nil
	st.users["alice"].FailedAttempts = 0
	w = httptest.NewRecorder()
	h(w, loginReq(`{"username":"alice","password":"correct-horse-battery"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("valid local login: got %d, body %s", w.Code, w.Body.String())
	}
	var resp LoginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	user, role, tenant, _, err := VerifyToken(resp.Token, secret)
	if err != nil || user != "alice" || role != "operator" || tenant != "tenant-a" {
		t.Fatalf("token claims = %q %q %q err=%v", user, role, tenant, err)
	}

	// Enable MFA and require a valid TOTP code.
	code, err := totp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetLocalUserMFA(context.Background(), "alice", code, true); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	h(w, loginReq(`{"username":"alice","password":"correct-horse-battery"}`))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing TOTP: got %d, want 401", w.Code)
	}
	nowCode, err := totp.Code(code, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	h(w, loginReq(`{"username":"alice","password":"correct-horse-battery","totp_code":"`+nowCode+`"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("valid TOTP login: got %d, body %s", w.Code, w.Body.String())
	}

	// Disabled accounts cannot log in even with correct credentials.
	st.users["alice"].Status = "disabled"
	st.users["alice"].MFAEnabled = false
	w = httptest.NewRecorder()
	h(w, loginReq(`{"username":"alice","password":"correct-horse-battery"}`))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("disabled login: got %d, want 401", w.Code)
	}

	actions := strings.Join(st.auditActions(), ",")
	if !strings.Contains(actions, "LOGIN_FAILED") || !strings.Contains(actions, "LOGIN_SUCCESS") {
		t.Fatalf("expected login audit entries, got %s", actions)
	}
}

func TestAPITokenAuthMiddleware(t *testing.T) {
	st := newIAMMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	raw := "jn_" + strings.Repeat("ab", 32)
	if err := st.CreateAPIToken(context.Background(), &store.APIToken{
		TokenID: "tok1", Name: "ci-runner", Prefix: raw[:12], TokenHash: tokenHash(raw),
		Role: "operator", TenantID: "acme",
	}); err != nil {
		t.Fatal(err)
	}

	var gotUser, gotRole, gotTenant string
	handler := AuthMiddlewareWithTokens([]byte("jwt-secret-0123456789abcdef012345"), []byte("agent-secret"), false, nil, nil, api.verifyAPIToken)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotUser, _ = r.Context().Value(UserContextKey).(string)
			gotRole, _ = r.Context().Value(RoleContextKey).(string)
			gotTenant, _ = r.Context().Value(TenantContextKey).(string)
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest(http.MethodGet, "/api/assets", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("valid API token: got %d, body %s", w.Code, w.Body.String())
	}
	if gotUser != "api-token:ci-runner" || gotRole != "operator" || gotTenant != "acme" {
		t.Fatalf("token context = %q %q %q", gotUser, gotRole, gotTenant)
	}

	// Unknown jn_ token is rejected.
	req = httptest.NewRequest(http.MethodGet, "/api/assets", nil)
	req.Header.Set("Authorization", "Bearer jn_does-not-exist")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown API token: got %d, want 401", w.Code)
	}

	// Revoked token is rejected.
	ok, err := st.RevokeAPIToken(context.Background(), "tok1", "acme")
	if err != nil || !ok {
		t.Fatalf("revoke: ok=%v err=%v", ok, err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/assets", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked API token: got %d, want 401", w.Code)
	}

	// Expired token is rejected.
	expired := time.Now().Add(-time.Minute)
	st.tokensByID["tok1"].RevokedAt = nil
	st.tokensByID["tok1"].ExpiresAt = &expired
	req = httptest.NewRequest(http.MethodGet, "/api/assets", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expired API token: got %d, want 401", w.Code)
	}

	// Per-token rate limit: two allowed requests per minute then 429 with Retry-After.
	limitedRaw := "jn_" + strings.Repeat("cd", 32)
	if err := st.CreateAPIToken(context.Background(), &store.APIToken{
		TokenID: "tok-limited", Name: "limited-runner", Prefix: limitedRaw[:12], TokenHash: tokenHash(limitedRaw),
		Role: "viewer", TenantID: "acme", RateLimitPerMinute: 2,
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		req = httptest.NewRequest(http.MethodGet, "/api/assets", nil)
		req.Header.Set("Authorization", "Bearer "+limitedRaw)
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("limited request %d: got %d body=%s", i+1, w.Code, w.Body.String())
		}
		if w.Header().Get("X-RateLimit-Limit") != "2" || w.Header().Get("X-RateLimit-Remaining") != fmt.Sprintf("%d", 1-i) || w.Header().Get("X-RateLimit-Reset") == "" {
			t.Fatalf("rate limit headers %d = %v", i+1, w.Header())
		}
	}
	req = httptest.NewRequest(http.MethodGet, "/api/assets", nil)
	req.Header.Set("Authorization", "Bearer "+limitedRaw)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("X-RateLimit-Remaining") != "0" || w.Header().Get("Retry-After") == "" ||
		!strings.Contains(w.Body.String(), "API token rate limit exceeded") {
		t.Fatalf("limited third request = %d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	// A different unlimited token is unaffected by the limited token's quota.
	unlimitedRaw := "jn_" + strings.Repeat("ef", 32)
	if err := st.CreateAPIToken(context.Background(), &store.APIToken{
		TokenID: "tok-unlimited", Name: "unlimited-runner", Prefix: unlimitedRaw[:12], TokenHash: tokenHash(unlimitedRaw),
		Role: "viewer", TenantID: "acme",
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		req = httptest.NewRequest(http.MethodGet, "/api/assets", nil)
		req.Header.Set("Authorization", "Bearer "+unlimitedRaw)
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("unlimited request %d: got %d", i+1, w.Code)
		}
		if w.Header().Get("X-RateLimit-Limit") != "" {
			t.Fatalf("unlimited token should not emit rate limit headers: %v", w.Header())
		}
	}
}

func TestAdminAPITokensLifecycle(t *testing.T) {
	st := newIAMMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	req := iamCtxRequest(http.MethodPost, "/api/admin/api-tokens",
		`{"name":"ci-runner","role":"operator","expires_in_hours":24,"rate_limit_per_minute":60}`, "admin", "admin", "tenant-a")
	w := httptest.NewRecorder()
	api.adminAPITokens(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create token: got %d, body %s", w.Code, w.Body.String())
	}
	var created struct {
		Token              string `json:"token"`
		TokenID            string `json:"token_id"`
		Prefix             string `json:"prefix"`
		Role               string `json:"role"`
		RateLimitPerMinute int    `json:"rate_limit_per_minute"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, "jn_") || len(created.Token) < 60 || created.Prefix != created.Token[:12] || created.RateLimitPerMinute != 60 {
		t.Fatalf("unexpected token creation response: %+v", created)
	}
	// Only the hash is stored, and a real stored record must resolve through the verifier.
	stored, err := st.GetAPITokenByHash(context.Background(), tokenHash(created.Token))
	if err != nil || stored.TokenID != created.TokenID || stored.TenantID != "tenant-a" || stored.RateLimitPerMinute != 60 {
		t.Fatalf("stored token = %+v err=%v", stored, err)
	}
	actor, role, tenant, _, _, scoped, tokenID, rateLimit, ok := api.verifyAPIToken(context.Background(), created.Token)
	if !ok || scoped || actor != "api-token:ci-runner" || role != "operator" || tenant != "tenant-a" || tokenID != created.TokenID || rateLimit != 60 {
		t.Fatalf("verify created token = %q %q %q scoped=%v ok=%v", actor, role, tenant, scoped, ok)
	}

	// Listing never exposes the token hash.
	req = iamCtxRequest(http.MethodGet, "/api/admin/api-tokens", "", "admin", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminAPITokens(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("list tokens: got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), stored.TokenHash) || strings.Contains(w.Body.String(), created.Token) {
		t.Fatalf("token listing leaked secret material: %s", w.Body.String())
	}

	// Cross-tenant revoke returns 404 and leaves the token active.
	req = iamCtxRequest(http.MethodDelete, "/api/admin/api-tokens?id="+created.TokenID, "", "admin", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.adminAPITokens(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant revoke: got %d, want 404", w.Code)
	}
	if _, _, _, _, _, _, _, _, ok := api.verifyAPIToken(context.Background(), created.Token); !ok {
		t.Fatal("token should still be active after cross-tenant revoke attempt")
	}

	// Owner-tenant revoke succeeds once, then reports not found.
	req = iamCtxRequest(http.MethodDelete, "/api/admin/api-tokens?id="+created.TokenID, "", "admin", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminAPITokens(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: got %d, body %s", w.Code, w.Body.String())
	}
	if _, _, _, _, _, _, _, _, ok := api.verifyAPIToken(context.Background(), created.Token); ok {
		t.Fatal("revoked token must not verify")
	}
	req = iamCtxRequest(http.MethodDelete, "/api/admin/api-tokens?id="+created.TokenID, "", "admin", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminAPITokens(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("second revoke: got %d, want 404", w.Code)
	}

	// Invalid role is rejected.
	req = iamCtxRequest(http.MethodPost, "/api/admin/api-tokens", `{"name":"bad","role":"superuser"}`, "admin", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminAPITokens(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid role: got %d, want 400", w.Code)
	}

	// Rate-limit validation on create and PATCH quota update.
	for _, body := range []string{
		`{"name":"bad-limit","role":"viewer","rate_limit_per_minute":-1}`,
		`{"name":"bad-limit","role":"viewer","rate_limit_per_minute":100001}`,
	} {
		req = iamCtxRequest(http.MethodPost, "/api/admin/api-tokens", body, "admin", "admin", "tenant-a")
		w = httptest.NewRecorder()
		api.adminAPITokens(w, req)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "rate_limit_per_minute") {
			t.Fatalf("invalid rate limit %s: got %d %s", body, w.Code, w.Body.String())
		}
	}
	req = iamCtxRequest(http.MethodPost, "/api/admin/api-tokens", `{"name":"patchable","role":"viewer","rate_limit_per_minute":75}`, "admin", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminAPITokens(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create patchable token: got %d %s", w.Code, w.Body.String())
	}
	var patchable struct {
		Token   string `json:"token"`
		TokenID string `json:"token_id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &patchable)
	for _, tc := range []struct{ body, msg string }{
		{`{}`, "rate_limit_per_minute is required"},
		{`{"rate_limit_per_minute":-1}`, "rate_limit_per_minute is required"},
		{`{"rate_limit_per_minute":100001}`, "rate_limit_per_minute is required"},
	} {
		req = iamCtxRequest(http.MethodPatch, "/api/admin/api-tokens/"+patchable.TokenID, tc.body, "admin", "admin", "tenant-a")
		w = httptest.NewRecorder()
		api.adminAPITokenByID(w, req)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("patch validation %s: got %d %s", tc.body, w.Code, w.Body.String())
		}
	}
	req = iamCtxRequest(http.MethodPatch, "/api/admin/api-tokens/"+patchable.TokenID, `{"rate_limit_per_minute":25}`, "admin", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminAPITokenByID(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"rate_limit_per_minute":25`) {
		t.Fatalf("patch quota: got %d %s", w.Code, w.Body.String())
	}
	if last := st.audit[len(st.audit)-1]; last.Action != "IAM_API_TOKEN_QUOTA_UPDATE" || !strings.Contains(last.Details, "rate_limit_per_minute=25") {
		t.Fatalf("quota audit = %+v", last)
	}
	_, _, _, _, _, _, patchedID, patchedLimit, ok := api.verifyAPIToken(context.Background(), patchable.Token)
	if !ok || patchedID != patchable.TokenID || patchedLimit != 25 {
		t.Fatalf("patched token verify id=%q limit=%d ok=%v", patchedID, patchedLimit, ok)
	}
	req = iamCtxRequest(http.MethodPatch, "/api/admin/api-tokens/"+patchable.TokenID, `{"rate_limit_per_minute":10}`, "admin", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.adminAPITokenByID(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant patch quota: got %d", w.Code)
	}
}

func tokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func TestAdminUsersTenantScopeAndLastAdmin(t *testing.T) {
	st := newIAMMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	// Create an admin and a viewer in tenant-a.
	for _, body := range []string{
		`{"username":"root-a","password":"correct-horse-battery","role":"admin"}`,
		`{"username":"viewer-a","password":"correct-horse-battery","role":"viewer"}`,
	} {
		req := iamCtxRequest(http.MethodPost, "/api/admin/users", body, "root-a", "admin", "tenant-a")
		w := httptest.NewRecorder()
		api.adminUsers(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("create %s: got %d, body %s", body, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "password_hash") || strings.Contains(w.Body.String(), "correct-horse-battery") {
			t.Fatalf("user response leaked password material: %s", w.Body.String())
		}
	}
	if len(st.users["root-a"].PasswordHash) < 20 || !strings.HasPrefix(st.users["root-a"].PasswordHash, "$2") {
		t.Fatal("password should be stored as a bcrypt hash")
	}

	// Another tenant cannot update or delete tenant-a's user.
	req := iamCtxRequest(http.MethodPost, "/api/admin/users", `{"username":"root-a","password":"another-long-password","role":"viewer"}`, "evil", "admin", "tenant-b")
	w := httptest.NewRecorder()
	api.adminUsers(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant update: got %d, want 404", w.Code)
	}
	req = iamCtxRequest(http.MethodDelete, "/api/admin/users/root-a", "", "evil", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.adminUserByUsername(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete: got %d, want 404", w.Code)
	}

	// Cannot delete self, and cannot delete the last active admin.
	req = iamCtxRequest(http.MethodDelete, "/api/admin/users/root-a", "", "root-a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminUserByUsername(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("self delete: got %d, want 409", w.Code)
	}
	req = iamCtxRequest(http.MethodDelete, "/api/admin/users/root-a", "", "someone-else", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminUserByUsername(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("last admin delete: got %d, want 409", w.Code)
	}
	// Last active admin cannot be demoted either.
	req = iamCtxRequest(http.MethodPost, "/api/admin/users", `{"username":"root-a","role":"viewer"}`, "root-a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminUsers(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("last admin demote: got %d, want 409", w.Code)
	}

	// A second admin can be deleted; the viewer can be deleted.
	req = iamCtxRequest(http.MethodPost, "/api/admin/users", `{"username":"root-a2","password":"correct-horse-battery","role":"admin"}`, "root-a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminUsers(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create second admin: got %d, body %s", w.Code, w.Body.String())
	}
	req = iamCtxRequest(http.MethodDelete, "/api/admin/users/root-a2", "", "root-a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminUserByUsername(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("delete second admin: got %d, body %s", w.Code, w.Body.String())
	}

	// Listing is tenant-scoped and hides secrets.
	req = iamCtxRequest(http.MethodGet, "/api/admin/users", "", "root-a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.adminUsers(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "viewer-a") {
		t.Fatalf("list users: got %d, body %s", w.Code, w.Body.String())
	}
	req = iamCtxRequest(http.MethodGet, "/api/admin/users", "", "admin-b", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.adminUsers(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "viewer-a") {
		t.Fatalf("tenant-b list leaked tenant-a users: %s", w.Body.String())
	}
}

func TestLocalMFAEnrollmentFlow(t *testing.T) {
	st := newIAMMockStore()
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct-horse-battery"), bcrypt.MinCost)
	st.users["bob"] = &store.LocalUser{
		UserID: "u-bob", Username: "bob", PasswordHash: string(hash),
		Role: "viewer", TenantID: "default", Status: "active",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	api := &API{store: st, revoked: newRevocationCache()}

	// Enroll requires a local user (and never allows replacing an active MFA secret).
	req := iamCtxRequest(http.MethodPost, "/api/auth/mfa/enroll", "", "api-token:ci", "admin", "default")
	w := httptest.NewRecorder()
	api.mfaEnroll(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("api-token enroll: got %d, want 400", w.Code)
	}
	req = iamCtxRequest(http.MethodPost, "/api/auth/mfa/enroll", "", "bob", "viewer", "default")
	w = httptest.NewRecorder()
	api.mfaEnroll(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("enroll: got %d, body %s", w.Code, w.Body.String())
	}
	var enrolled struct {
		Secret string `json:"secret"`
		URI    string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &enrolled); err != nil {
		t.Fatal(err)
	}
	if enrolled.Secret == "" || !strings.HasPrefix(enrolled.URI, "otpauth://totp/") {
		t.Fatalf("unexpected enrollment response: %+v", enrolled)
	}
	if st.users["bob"].MFAEnabled {
		t.Fatal("MFA must stay disabled until verified")
	}

	req = iamCtxRequest(http.MethodPost, "/api/auth/mfa/verify", `{"password":"wrong-password","code":"000000"}`, "bob", "viewer", "default")
	w = httptest.NewRecorder()
	api.mfaVerify(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("verify wrong password: got %d, want 401", w.Code)
	}
	code, err := totp.Code(enrolled.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req = iamCtxRequest(http.MethodPost, "/api/auth/mfa/verify", `{"password":"correct-horse-battery","code":"`+code+`"}`, "bob", "viewer", "default")
	w = httptest.NewRecorder()
	api.mfaVerify(w, req)
	if w.Code != http.StatusOK || !st.users["bob"].MFAEnabled {
		t.Fatalf("verify: got %d, enabled=%v, body %s", w.Code, st.users["bob"].MFAEnabled, w.Body.String())
	}

	// Re-enrollment cannot silently disable an active second factor.
	req = iamCtxRequest(http.MethodPost, "/api/auth/mfa/enroll", "", "bob", "viewer", "default")
	w = httptest.NewRecorder()
	api.mfaEnroll(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("re-enroll while active: got %d, want 409", w.Code)
	}

	// Disable requires both password and a valid current code.
	req = iamCtxRequest(http.MethodPost, "/api/auth/mfa/disable", `{"password":"correct-horse-battery","code":"000000"}`, "bob", "viewer", "default")
	w = httptest.NewRecorder()
	api.mfaDisable(w, req)
	if code != "000000" && w.Code != http.StatusUnauthorized {
		t.Fatalf("disable wrong code: got %d, want 401", w.Code)
	}
	code, _ = totp.Code(enrolled.Secret, time.Now())
	req = iamCtxRequest(http.MethodPost, "/api/auth/mfa/disable", `{"password":"correct-horse-battery","code":"`+code+`"}`, "bob", "viewer", "default")
	w = httptest.NewRecorder()
	api.mfaDisable(w, req)
	if w.Code != http.StatusOK || st.users["bob"].MFAEnabled || st.users["bob"].MFASecret != "" {
		t.Fatalf("disable: got %d, enabled=%v, body %s", w.Code, st.users["bob"].MFAEnabled, w.Body.String())
	}
	actions := strings.Join(st.auditActions(), ",")
	if !strings.Contains(actions, "MFA_ENABLED") || !strings.Contains(actions, "MFA_DISABLED") {
		t.Fatalf("expected MFA audit entries, got %s", actions)
	}
}

func TestChangePasswordLocalUserAndRevocation(t *testing.T) {
	st := newIAMMockStore()
	oldHash, _ := bcrypt.GenerateFromPassword([]byte("old-password-123"), bcrypt.MinCost)
	st.users["carol"] = &store.LocalUser{
		UserID: "u-carol", Username: "carol", PasswordHash: string(oldHash),
		Role: "operator", TenantID: "tenant-a", Status: "active",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	api := &API{store: st, revoked: newRevocationCache()}
	secret := []byte("0123456789abcdef0123456789abcdef")

	req := iamCtxRequest(http.MethodPost, "/api/auth/change-password",
		`{"current_password":"old-password-123","new_password":"new-password-456"}`, "carol", "operator", "tenant-a")
	w := httptest.NewRecorder()
	api.changePassword(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("change password: got %d, body %s", w.Code, w.Body.String())
	}
	if bcrypt.CompareHashAndPassword([]byte(st.users["carol"].PasswordHash), []byte("new-password-456")) != nil {
		t.Fatal("stored password hash was not updated")
	}
	if api.revoked.before("carol") == 0 {
		t.Fatal("password change should advance the revocation cutoff")
	}

	// Old password no longer works; new password does.
	h := LoginHandler(secret, false, nil, st)
	w = httptest.NewRecorder()
	h(w, loginReq(`{"username":"carol","password":"old-password-123"}`))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("old password: got %d, want 401", w.Code)
	}
	w = httptest.NewRecorder()
	h(w, loginReq(`{"username":"carol","password":"new-password-456"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("new password: got %d, body %s", w.Code, w.Body.String())
	}

	// Wrong current password and short new password are rejected.
	st.users["carol"].FailedAttempts = 0
	req = iamCtxRequest(http.MethodPost, "/api/auth/change-password",
		`{"current_password":"bad","new_password":"another-password-789"}`, "carol", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.changePassword(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current password: got %d, want 401", w.Code)
	}
	req = iamCtxRequest(http.MethodPost, "/api/auth/change-password",
		`{"current_password":"new-password-456","new_password":"short"}`, "carol", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.changePassword(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("short new password: got %d, want 400", w.Code)
	}

	// API token actors cannot change passwords.
	req = iamCtxRequest(http.MethodPost, "/api/auth/change-password",
		`{"current_password":"x","new_password":"another-password-789"}`, "api-token:ci", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.changePassword(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("api-token change-password: got %d, want 400", w.Code)
	}
}

func TestAdminRevokeUserSessions(t *testing.T) {
	st := newIAMMockStore()
	hash, _ := bcrypt.GenerateFromPassword([]byte("long-password-123"), bcrypt.MinCost)
	st.users["alice"] = &store.LocalUser{
		UserID: "u-alice", Username: "alice", PasswordHash: string(hash),
		Role: "operator", TenantID: "tenant-a", Status: "active",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	api := &API{store: st, revoked: newRevocationCache()}
	secret := []byte("0123456789abcdef0123456789abcdef")
	oldToken, err := GenerateToken("alice", "operator", "tenant-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	bobToken, err := GenerateToken("bob", "viewer", "tenant-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	if cut := api.revoked.before("alice"); cut != 0 {
		t.Fatalf("unexpected initial cutoff %d", cut)
	}

	// Malformed paths and methods.
	w := httptest.NewRecorder()
	api.adminUserByUsername(w, iamCtxRequest(http.MethodGet, "/api/admin/users/alice/revoke-sessions", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET revoke-sessions = %d, want 405", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminUserByUsername(w, iamCtxRequest(http.MethodPost, "/api/admin/users//revoke-sessions", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("empty username revoke-sessions = %d, want 404", w.Code)
	}

	// Cross-tenant requests cannot revoke another tenant's user.
	w = httptest.NewRecorder()
	api.adminUserByUsername(w, iamCtxRequest(http.MethodPost, "/api/admin/users/alice/revoke-sessions", "", "admin-b", "admin", "tenant-b"))
	if w.Code != http.StatusNotFound || api.revoked.before("alice") != 0 {
		t.Fatalf("cross-tenant revoke = %d cutoff=%d, want 404/0", w.Code, api.revoked.before("alice"))
	}
	w = httptest.NewRecorder()
	api.adminUserByUsername(w, iamCtxRequest(http.MethodPost, "/api/admin/users/missing/revoke-sessions", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing user revoke = %d, want 404", w.Code)
	}

	// Revocation succeeds, advances the cutoff, and audits without secrets.
	w = httptest.NewRecorder()
	api.adminUserByUsername(w, iamCtxRequest(http.MethodPost, "/api/admin/users/alice/revoke-sessions", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("revoke sessions = %d, body %s", w.Code, w.Body.String())
	}
	var resp struct {
		Status   string `json:"status"`
		Username string `json:"username"`
		TenantID string `json:"tenant_id"`
		Cutoff   int64  `json:"invalid_before"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "revoked" || resp.Username != "alice" || resp.TenantID != "tenant-a" || resp.Cutoff <= time.Now().Unix() {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if got := api.revoked.before("alice"); got != resp.Cutoff {
		t.Fatalf("cache cutoff = %d, want %d", got, resp.Cutoff)
	}
	actions := strings.Join(st.auditActions(), ",")
	if !strings.Contains(actions, "IAM_USER_SESSIONS_REVOKED") {
		t.Fatalf("expected IAM_USER_SESSIONS_REVOKED audit, got %s", actions)
	}
	if strings.Contains(st.audit[len(st.audit)-1].Details, string(hash)) {
		t.Fatal("audit details leaked password hash")
	}

	// The revoked user's earlier token is rejected; other users are unaffected.
	handler := AuthMiddleware(secret, secret, false, api.revoked.beforeCtx, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	req.Header.Set("Authorization", "Bearer "+oldToken)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("old token after revocation = %d, want 401", w.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	req.Header.Set("Authorization", "Bearer "+bobToken)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("other user's token after revocation = %d, want 200", w.Code)
	}

	// New login still works after revocation (override mirrors the local hash).
	login := LoginHandler(secret, false, nil, st)
	w = httptest.NewRecorder()
	login(w, loginReq(`{"username":"alice","password":"long-password-123"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("login after revoke = %d, body %s", w.Code, w.Body.String())
	}
}

var _ = config.DefaultTenant
