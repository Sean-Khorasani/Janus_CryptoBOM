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

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type enrollmentTokenMockStore struct {
	handlerMockStore
	mu     sync.Mutex
	tokens map[string]*store.AgentEnrollmentToken
	audits []store.AuditLog
}

func newEnrollmentTokenMockStore() *enrollmentTokenMockStore {
	return &enrollmentTokenMockStore{tokens: map[string]*store.AgentEnrollmentToken{}}
}

func (m *enrollmentTokenMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func (m *enrollmentTokenMockStore) CreateAgentEnrollmentToken(_ context.Context, t *store.AgentEnrollmentToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *t
	c.CreatedAt = time.Now()
	m.tokens[t.TokenID] = &c
	t.CreatedAt = c.CreatedAt
	return nil
}

func (m *enrollmentTokenMockStore) ListAgentEnrollmentTokensForTenant(_ context.Context, tenantID string) ([]store.AgentEnrollmentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.AgentEnrollmentToken{}
	for _, t := range m.tokens {
		if t.TenantID == tenantID {
			out = append(out, *t)
		}
	}
	return out, nil
}

func (m *enrollmentTokenMockStore) RevokeAgentEnrollmentTokenForTenant(_ context.Context, tokenID, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[tokenID]
	if !ok || t.TenantID != tenantID || t.RevokedAt != nil || t.UsedAt != nil {
		return pgx.ErrNoRows
	}
	now := time.Now()
	t.RevokedAt = &now
	return nil
}

func TestAdminEnrollmentTokensTenantScopeAndLifecycle(t *testing.T) {
	st := newEnrollmentTokenMockStore()
	api := &API{
		store: st,
		cfg:   config.Config{AgentKeyMaster: []byte("0123456789abcdef0123456789abcdef")},
	}
	handler := RequireRole([]string{"admin"})(http.HandlerFunc(api.adminEnrollmentTokens))

	// Viewers are forbidden by the admin gate.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, iamCtxRequest(http.MethodGet, "/api/admin/enrollment-tokens", "", "viewer", "viewer", "tenant-a"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer list: got %d, want 403", rec.Code)
	}

	// Create a tenant-a token binding host and label.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, iamCtxRequest(http.MethodPost, "/api/admin/enrollment-tokens",
		`{"label":"web-01","host_uuid":"host-1","expires_in_minutes":30}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token: got %d body %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Token     string `json:"token"`
		TokenID   string `json:"token_id"`
		TenantID  string `json:"tenant_id"`
		ExpiresAt string `json:"expires_at"`
		Status    string `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, "jen_") || len(created.Token) != 68 {
		t.Fatalf("unexpected enrollment token format: %q (len %d)", created.Token, len(created.Token))
	}
	if created.TenantID != "tenant-a" || created.Status != "active" || created.ExpiresAt == "" {
		t.Fatalf("created response = %+v", created)
	}
	sum := sha256.Sum256([]byte(created.Token))
	wantHash := hex.EncodeToString(sum[:])
	st.mu.Lock()
	stored := *st.tokens[created.TokenID]
	st.mu.Unlock()
	if stored.TokenHash != wantHash || stored.TenantID != "tenant-a" || stored.Label != "web-01" || stored.HostUUID != "host-1" || stored.CreatedBy != "admin-a" {
		t.Fatalf("stored token = %+v", stored)
	}
	if stored.ExpiresAt.Before(time.Now().Add(25*time.Minute)) || stored.ExpiresAt.After(time.Now().Add(35*time.Minute)) {
		t.Fatalf("unexpected expiry: %v", stored.ExpiresAt)
	}

	// List returns metadata only (never raw token or hash), scoped to tenant-a.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, iamCtxRequest(http.MethodGet, "/api/admin/enrollment-tokens", "", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("list: got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"status":"active"`) || !strings.Contains(body, "web-01") {
		t.Fatalf("list body = %s", body)
	}
	if strings.Contains(body, created.Token) || strings.Contains(body, wantHash) {
		t.Fatalf("list leaked token material: %s", body)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, iamCtxRequest(http.MethodGet, "/api/admin/enrollment-tokens", "", "admin-b", "admin", "tenant-b"))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "web-01") {
		t.Fatalf("tenant-b list leaked tenant-a token: %d %s", rec.Code, rec.Body.String())
	}

	// Cross-tenant revoke is 404 and leaves the token active.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, iamCtxRequest(http.MethodDelete, "/api/admin/enrollment-tokens?id="+created.TokenID, "", "admin-b", "admin", "tenant-b"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant revoke: got %d, want 404", rec.Code)
	}
	st.mu.Lock()
	stillActive := st.tokens[created.TokenID].RevokedAt == nil
	st.mu.Unlock()
	if !stillActive {
		t.Fatal("cross-tenant revoke modified token")
	}

	// Owner revoke succeeds once, then 404.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, iamCtxRequest(http.MethodDelete, "/api/admin/enrollment-tokens?id="+created.TokenID, "", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke: got %d body %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, iamCtxRequest(http.MethodDelete, "/api/admin/enrollment-tokens?id="+created.TokenID, "", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second revoke: got %d, want 404", rec.Code)
	}

	// Validation: bad TTL / missing master key.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, iamCtxRequest(http.MethodPost, "/api/admin/enrollment-tokens", `{"expires_in_minutes":10081}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad ttl: got %d, want 400", rec.Code)
	}
	noKey := &API{store: st}
	rec = httptest.NewRecorder()
	RequireRole([]string{"admin"})(http.HandlerFunc(noKey.adminEnrollmentTokens)).ServeHTTP(rec,
		iamCtxRequest(http.MethodPost, "/api/admin/enrollment-tokens", `{}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing master key: got %d, want 503", rec.Code)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	var sawCreate, sawRevoke bool
	for _, al := range st.audits {
		if al.Action == "AGENT_ENROLLMENT_TOKEN_CREATE" {
			sawCreate = true
			if strings.Contains(al.Details, created.Token) {
				t.Fatalf("audit leaked raw enrollment token: %s", al.Details)
			}
		}
		if al.Action == "AGENT_ENROLLMENT_TOKEN_REVOKE" {
			sawRevoke = true
		}
	}
	if !sawCreate || !sawRevoke {
		t.Fatalf("missing audit entries: %+v", st.audits)
	}
}
