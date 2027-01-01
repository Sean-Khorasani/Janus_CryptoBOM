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
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/store"
)

type breakGlassMockStore struct {
	*iamMockStore
	accounts map[string]*store.BreakGlassAccount
}

func newBreakGlassMockStore() *breakGlassMockStore {
	return &breakGlassMockStore{iamMockStore: newIAMMockStore(), accounts: map[string]*store.BreakGlassAccount{}}
}

func (m *breakGlassMockStore) CreateBreakGlassAccount(_ context.Context, b *store.BreakGlassAccount) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.accounts[b.Username]; exists {
		return &pgconnUniqueStub{}
	}
	copied := *b
	copied.CreatedAt = time.Now().UTC()
	m.accounts[b.Username] = &copied
	b.CreatedAt = copied.CreatedAt
	return nil
}

// pgconnUniqueStub is a plain error used only for mock duplicate detection.
type pgconnUniqueStub struct{}

func (*pgconnUniqueStub) Error() string { return "duplicate break-glass account" }

func (m *breakGlassMockStore) GetBreakGlassAccount(_ context.Context, username string) (*store.BreakGlassAccount, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	account, ok := m.accounts[username]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copied := *account
	return &copied, nil
}

func (m *breakGlassMockStore) ListBreakGlassAccounts(_ context.Context, tenantID string) ([]store.BreakGlassAccount, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.BreakGlassAccount{}
	for _, account := range m.accounts {
		if account.TenantID == tenantID {
			out = append(out, *account)
		}
	}
	return out, nil
}

func (m *breakGlassMockStore) RevokeBreakGlassAccount(_ context.Context, tenantID, username string, revokedAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	account, ok := m.accounts[username]
	if !ok || account.TenantID != tenantID || account.RevokedAt != nil {
		return false, nil
	}
	t := revokedAt
	account.RevokedAt = &t
	if user, exists := m.users[username]; exists {
		user.Status = "disabled"
		user.UpdatedAt = time.Now().UTC()
	}
	return true, nil
}

func TestBreakGlassCreateListRevokeAndLogin(t *testing.T) {
	st := newBreakGlassMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	// Validation.
	for _, bad := range []string{
		`not-json`,
		`{"reason":""}`,
		`{"reason":"bad\u0001reason"}`,
		`{"reason":"ok","ttl_minutes":4}`,
		`{"reason":"ok","ttl_minutes":241}`,
	} {
		w := httptest.NewRecorder()
		api.adminBreakGlass(w, iamCtxRequest(http.MethodPost, "/api/admin/break-glass", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad break-glass %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Create with default TTL.
	before := time.Now().UTC()
	w := httptest.NewRecorder()
	api.adminBreakGlass(w, iamCtxRequest(http.MethodPost, "/api/admin/break-glass", `{"reason":"SEV-1 admin lockout"}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create break-glass = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		Username  string    `json:"username"`
		Password  string    `json:"password"`
		Role      string    `json:"role"`
		Reason    string    `json:"reason"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Username, "breakglass-") || len(created.Password) < 24 || created.Role != "admin" ||
		created.Reason != "SEV-1 admin lockout" {
		t.Fatalf("created break-glass response = %+v", created)
	}
	if created.ExpiresAt.Before(before.Add(59*time.Minute)) || created.ExpiresAt.After(time.Now().Add(61*time.Minute)) {
		t.Fatalf("default expires_at = %s", created.ExpiresAt)
	}
	stored := st.users[created.Username]
	if stored == nil || stored.Role != "admin" || stored.Status != "active" || stored.TenantID != "tenant-a" ||
		bcrypt.CompareHashAndPassword([]byte(stored.PasswordHash), []byte(created.Password)) != nil {
		t.Fatalf("stored break-glass user = %+v", stored)
	}
	account := st.accounts[created.Username]
	if account == nil || account.Reason != "SEV-1 admin lockout" || account.CreatedBy != "root" || account.TenantID != "tenant-a" {
		t.Fatalf("stored break-glass account = %+v", account)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "IAM_BREAK_GLASS_CREATE" || strings.Contains(lastAudit.Details, created.Password) ||
		!strings.Contains(lastAudit.Details, "username="+created.Username) || !strings.Contains(lastAudit.Details, "reason=SEV-1 admin lockout") {
		t.Fatalf("break-glass create audit = %+v", lastAudit)
	}

	// List returns active status; expired accounts report expired and inactive.
	expiredName := "breakglass-expired"
	st.accounts[expiredName] = &store.BreakGlassAccount{
		Username: expiredName, TenantID: "tenant-a", Reason: "old", CreatedBy: "root",
		ExpiresAt: time.Now().UTC().Add(-time.Minute), CreatedAt: time.Now().UTC().Add(-time.Hour),
	}
	st.accounts["breakglass-other"] = &store.BreakGlassAccount{
		Username: "breakglass-other", TenantID: "tenant-b", Reason: "other", CreatedBy: "root-b",
		ExpiresAt: time.Now().UTC().Add(time.Hour), CreatedAt: time.Now().UTC(),
	}
	w = httptest.NewRecorder()
	api.adminBreakGlass(w, iamCtxRequest(http.MethodGet, "/api/admin/break-glass", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("list break-glass = %d %s", w.Code, w.Body.String())
	}
	var listed []breakGlassAccountView
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, item := range listed {
		statuses[item.Username] = item.Status
	}
	if len(listed) != 2 || statuses[created.Username] != "active" || statuses[expiredName] != "expired" {
		t.Fatalf("listed break-glass = %+v", listed)
	}
	if strings.Contains(w.Body.String(), "breakglass-other") {
		t.Fatal("list leaked other tenant break-glass account")
	}

	// Active break-glass login succeeds, audit reason=break_glass, JWT exp capped at expires_at.
	secret := []byte("break-glass-secret")
	login := LoginHandler(secret, false, nil, st)
	w = httptest.NewRecorder()
	login(w, httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"`+created.Username+`","password":"`+created.Password+`"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("break-glass login = %d %s", w.Code, w.Body.String())
	}
	var loginResp LoginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &loginResp); err != nil {
		t.Fatal(err)
	}
	payload, err := VerifyTokenPayload(loginResp.Token, secret)
	if err != nil || payload.Role != "admin" || payload.Sub != created.Username {
		t.Fatalf("break-glass token payload = %+v err=%v", payload, err)
	}
	if payload.Exp > account.ExpiresAt.Unix() || payload.Exp <= time.Now().Unix() {
		t.Fatalf("break-glass token exp=%d, expires_at=%d", payload.Exp, account.ExpiresAt.Unix())
	}
	foundLogin := false
	for _, audit := range st.audit {
		if audit.Action == "LOGIN_SUCCESS" && audit.Username == created.Username && strings.Contains(audit.Details, "reason=break_glass") {
			foundLogin = true
		}
	}
	if !foundLogin {
		t.Fatalf("break-glass login audit missing: %+v", st.audit)
	}

	// Expired break-glass accounts cannot log in.
	st.users[expiredName] = &store.LocalUser{
		Username: expiredName, Role: "admin", TenantID: "tenant-a", Status: "active",
		PasswordHash: stored.PasswordHash,
	}
	w = httptest.NewRecorder()
	login(w, httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"`+expiredName+`","password":"`+created.Password+`"}`)))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "break-glass account expired or revoked") {
		t.Fatalf("expired break-glass login = %d %s", w.Code, w.Body.String())
	}

	// Revocation gates: method/unknown/cross-tenant; success disables user, revokes sessions and audits.
	w = httptest.NewRecorder()
	api.adminBreakGlassItem(w, iamCtxRequest(http.MethodGet, "/api/admin/break-glass/"+created.Username, "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET break-glass item = %d", w.Code)
	}
	for _, tc := range []struct {
		username string
		tenant   string
		want     int
	}{
		{"missing", "tenant-a", http.StatusNotFound},
		{created.Username, "tenant-b", http.StatusNotFound},
		{"breakglass-other", "tenant-a", http.StatusNotFound},
	} {
		w = httptest.NewRecorder()
		api.adminBreakGlassItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/break-glass/"+tc.username, "", "root", "admin", tc.tenant))
		if w.Code != tc.want {
			t.Fatalf("revoke %s in %s = %d, want %d", tc.username, tc.tenant, w.Code, tc.want)
		}
	}
	w = httptest.NewRecorder()
	api.adminBreakGlassItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/break-glass/"+created.Username, "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"revoked"`) {
		t.Fatalf("revoke break-glass = %d %s", w.Code, w.Body.String())
	}
	if st.users[created.Username].Status != "disabled" || api.revoked.before(created.Username) == 0 {
		t.Fatalf("revoked break-glass user=%+v cutoff=%d", st.users[created.Username], api.revoked.before(created.Username))
	}
	lastAudit = st.audit[len(st.audit)-1]
	if lastAudit.Action != "IAM_BREAK_GLASS_REVOKE" || !strings.Contains(lastAudit.Details, "username="+created.Username) {
		t.Fatalf("break-glass revoke audit = %+v", lastAudit)
	}
	w = httptest.NewRecorder()
	api.adminBreakGlassItem(w, iamCtxRequest(http.MethodDelete, "/api/admin/break-glass/"+created.Username, "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("second revoke break-glass = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminBreakGlass(w, iamCtxRequest(http.MethodPut, "/api/admin/break-glass", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT break-glass collection = %d", w.Code)
	}
}
