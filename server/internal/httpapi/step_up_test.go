package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/totp"
)

func TestStepUpTokenIssueVerifyAndMiddleware(t *testing.T) {
	st := newIAMMockStore()
	secret := []byte("step-up-secret-0123456789abcdef")
	api := &API{store: st, jwtSecret: secret, revoked: newRevocationCache()}
	mfaSecret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-battery"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	st.users["alice"] = &store.LocalUser{
		Username: "alice", PasswordHash: string(hash), Role: "admin",
		TenantID: "tenant-a", Status: "active", MFAEnabled: true, MFASecret: mfaSecret,
	}
	st.users["bob"] = &store.LocalUser{
		Username: "bob", PasswordHash: string(hash), Role: "admin",
		TenantID: "tenant-a", Status: "active", MFAEnabled: false,
	}

	// API-token actors cannot request step-up.
	w := httptest.NewRecorder()
	api.authStepUp(w, iamCtxRequest(http.MethodPost, "/api/auth/step-up", `{}`, "api-token:ci", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "local user session") {
		t.Fatalf("api token step-up = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.authStepUp(w, iamCtxRequest(http.MethodGet, "/api/auth/step-up", "", "alice", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET step-up = %d", w.Code)
	}

	// MFA-disabled users must enable MFA first; bad JSON is 400.
	w = httptest.NewRecorder()
	api.authStepUp(w, iamCtxRequest(http.MethodPost, "/api/auth/step-up", `{"password":"correct-horse-battery","code":"000000"}`, "bob", "admin", "tenant-a"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "mfa_required") {
		t.Fatalf("MFA-disabled step-up = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.authStepUp(w, iamCtxRequest(http.MethodPost, "/api/auth/step-up", `not-json`, "alice", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad step-up JSON = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.authStepUp(w, iamCtxRequest(http.MethodPost, "/api/auth/step-up", ``, "missing", "admin", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing local user step-up = %d", w.Code)
	}

	// Bad password / bad code fail 401 and audit failures.
	nowCode, err := totp.Code(mfaSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	api.authStepUp(w, iamCtxRequest(http.MethodPost, "/api/auth/step-up", `{"password":"wrong-password","code":"`+nowCode+`"}`, "alice", "admin", "tenant-a"))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bad password step-up = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.authStepUp(w, iamCtxRequest(http.MethodPost, "/api/auth/step-up", `{"password":"correct-horse-battery","code":"000000"}`, "alice", "admin", "tenant-a"))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bad code step-up = %d %s", w.Code, w.Body.String())
	}
	actions := strings.Join(st.auditActions(), ",")
	if !strings.Contains(actions, "STEP_UP_FAILED") {
		t.Fatalf("expected STEP_UP_FAILED audit, got %s", actions)
	}

	// Valid password + TOTP issues a short-lived step-up token bound to user/tenant.
	w = httptest.NewRecorder()
	api.authStepUp(w, iamCtxRequest(http.MethodPost, "/api/auth/step-up", `{"password":"correct-horse-battery","code":"`+nowCode+`"}`, "alice", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("valid step-up = %d %s", w.Code, w.Body.String())
	}
	var issued struct {
		Token     string    `json:"step_up_token"`
		ExpiresAt time.Time `json:"expires_at"`
		TTL       int       `json:"ttl_seconds"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(issued.Token, "su_") || issued.TTL <= 0 || issued.ExpiresAt.Before(time.Now().Add(time.Minute)) {
		t.Fatalf("step-up response = %+v", issued)
	}
	claims, err := VerifyStepUpToken(issued.Token, secret)
	if err != nil || claims.Sub != "alice" || claims.Tenant != "tenant-a" || claims.Purpose != "janus.step_up" {
		t.Fatalf("step-up claims = %+v err=%v", claims, err)
	}
	if !strings.Contains(strings.Join(st.auditActions(), ","), "STEP_UP_GRANTED") {
		t.Fatalf("expected STEP_UP_GRANTED audit, got %v", st.auditActions())
	}

	// Token tampering, wrong secret, wrong key domain and expiry fail.
	parts := strings.Split(strings.TrimPrefix(issued.Token, "su_"), ".")
	if len(parts) != 2 || len(parts[1]) < 12 {
		t.Fatalf("issued step-up token shape = %+v", issued)
	}
	sig := []byte(parts[1])
	replacement := byte('A')
	if sig[10] == replacement {
		replacement = 'B'
	}
	sig[10] = replacement
	tampered := "su_" + parts[0] + "." + string(sig)
	if _, err := VerifyStepUpToken(tampered, secret); err == nil {
		t.Fatal("tampered step-up token should fail")
	}
	// Non-canonical trailing base64 bits must be rejected rather than decoding
	// to the same signature bytes.
	last := parts[1][len(parts[1])-1]
	nonCanonical := parts[1][:len(parts[1])-1] + "a"
	if last == 'a' {
		nonCanonical = parts[1][:len(parts[1])-1] + "b"
	}
	if _, err := VerifyStepUpToken("su_"+parts[0]+"."+nonCanonical, secret); err == nil {
		t.Fatal("non-canonical step-up token should fail")
	}
	if _, err := VerifyStepUpToken(issued.Token, []byte("another-secret")); err == nil {
		t.Fatal("wrong-secret step-up token should fail")
	}
	if _, err := VerifyStepUpToken(issued.Token, nil); err == nil {
		t.Fatal("empty-secret step-up token should fail")
	}
	shortToken, _, err := GenerateStepUpToken("alice", "tenant-a", time.Nanosecond, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyStepUpToken(shortToken, secret); err == nil {
		t.Fatal("expired step-up token should fail")
	}

	// Middleware binding: missing/wrong user/wrong tenant/expired rejected; valid passes.
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	guarded := RequireStepUpFor(secret, false)(ok)
	for _, tc := range []struct {
		name, user, tenant, token string
		want                      int
	}{
		{"missing", "alice", "tenant-a", "", http.StatusForbidden},
		{"wrong user", "bob", "tenant-a", issued.Token, http.StatusForbidden},
		{"wrong tenant", "alice", "tenant-b", issued.Token, http.StatusForbidden},
		{"expired", "alice", "tenant-a", shortToken, http.StatusForbidden},
		{"valid", "alice", "tenant-a", issued.Token, http.StatusOK},
	} {
		req := iamCtxRequest(http.MethodPost, "/api/tenant/archive", "", tc.user, "admin", tc.tenant)
		if tc.token != "" {
			req.Header.Set(stepUpHeader, tc.token)
		}
		w := httptest.NewRecorder()
		guarded.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatalf("step-up middleware %s = %d %s, want %d", tc.name, w.Code, w.Body.String(), tc.want)
		}
		if tc.want == http.StatusForbidden && !strings.Contains(w.Body.String(), `"code":"step_up_required"`) {
			t.Fatalf("step-up %s response missing code: %s", tc.name, w.Body.String())
		}
	}
	// Auth-disabled deployments bypass step-up.
	req := iamCtxRequest(http.MethodPost, "/api/tenant/archive", "", "dev-admin", "admin", "default")
	w = httptest.NewRecorder()
	RequireStepUpFor(secret, true)(ok).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("disableAuth step-up = %d", w.Code)
	}
	// Method filters let reads through without step-up.
	req = iamCtxRequest(http.MethodGet, "/api/admin/break-glass", "", "alice", "admin", "tenant-a")
	w = httptest.NewRecorder()
	RequireStepUpFor(secret, false, http.MethodPost, http.MethodDelete)(ok).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET with method-filtered step-up = %d", w.Code)
	}

}

func TestActiveMigrationRequiresStepUp(t *testing.T) {
	st := newIAMMockStore()
	secret := []byte("active-migration-secret-0123456789")
	api := &API{store: st, jwtSecret: secret, revoked: newRevocationCache()}

	// Active (dry_run=false) enqueue is rejected before any store access.
	req := iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"h1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"op-a", "operator", "tenant-a")
	w := httptest.NewRecorder()
	api.enqueueMigration(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"step_up_required"`) {
		t.Fatalf("active enqueue without step-up = %d %s", w.Code, w.Body.String())
	}

	// Active LLM remediation apply is rejected before lookup.
	req = iamCtxRequest(http.MethodPost, "/api/llm/suggestions/s1/apply", `{"dry_run":false}`, "op-a", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.applySuggestion(w, req, "s1")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"step_up_required"`) {
		t.Fatalf("active suggestion apply without step-up = %d %s", w.Code, w.Body.String())
	}

	// A valid step-up token passes the request-level check for the same actor/tenant.
	token, _, err := GenerateStepUpToken("op-a", "tenant-a", 5*time.Minute, secret)
	if err != nil {
		t.Fatal(err)
	}
	req = iamCtxRequest(http.MethodPost, "/api/migrations/enqueue", `{}`, "op-a", "operator", "tenant-a")
	req.Header.Set(stepUpHeader, token)
	w = httptest.NewRecorder()
	if !requireStepUpRequest(w, req, secret, false) {
		t.Fatalf("valid step-up request rejected: %d %s", w.Code, w.Body.String())
	}
}
