package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type tokenRotateMockStore struct {
	*handlerMockStore
	tokens map[string]*store.APIToken
	audits []store.AuditLog
}

func newTokenRotateMockStore() *tokenRotateMockStore {
	return &tokenRotateMockStore{handlerMockStore: &handlerMockStore{}, tokens: map[string]*store.APIToken{}}
}

func (m *tokenRotateMockStore) RotateAPIToken(_ context.Context, tokenID, tenantID, newHash, newPrefix string) (*store.APIToken, error) {
	tok, ok := m.tokens[tokenID]
	if !ok || tok.TenantID != tenantID || tok.RevokedAt != nil {
		return nil, pgx.ErrNoRows
	}
	if tok.ExpiresAt != nil && !tok.ExpiresAt.After(time.Now()) {
		return nil, pgx.ErrNoRows
	}
	tok.TokenHash = newHash
	tok.Prefix = newPrefix
	tok.LastUsedAt = nil
	copied := *tok
	return &copied, nil
}

func (m *tokenRotateMockStore) UpdateAPITokenRateLimit(_ context.Context, tenantID, tokenID string, limit int) (*store.APIToken, error) {
	tok, ok := m.tokens[tokenID]
	if !ok || tok.TenantID != tenantID || tok.RevokedAt != nil {
		return nil, pgx.ErrNoRows
	}
	tok.RateLimitPerMinute = limit
	copied := *tok
	return &copied, nil
}

func (m *tokenRotateMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestAdminAPITokenRotate(t *testing.T) {
	st := newTokenRotateMockStore()
	future := time.Now().Add(24 * time.Hour)
	st.tokens["tok-1"] = &store.APIToken{
		TokenID: "tok-1", Name: "ci", Prefix: "jn_oldprefix", TokenHash: "old-hash",
		Role: "operator", TenantID: "tenant-a", CreatedAt: time.Now(), ExpiresAt: &future,
		RateLimitPerMinute: 40,
	}
	revokedAt := time.Now()
	st.tokens["tok-revoked"] = &store.APIToken{
		TokenID: "tok-revoked", Name: "revoked", TenantID: "tenant-a", Role: "viewer", RevokedAt: &revokedAt,
	}
	st.tokens["tok-other"] = &store.APIToken{TokenID: "tok-other", Name: "other", TenantID: "tenant-b", Role: "viewer"}
	api := &API{store: st}

	w := httptest.NewRecorder()
	api.adminAPITokenByID(w, iamCtxRequest(http.MethodGet, "/api/admin/api-tokens/tok-1/rotate", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET rotate = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminAPITokenByID(w, iamCtxRequest(http.MethodPost, "/api/admin/api-tokens/tok-1/rotate", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator rotate = %d", w.Code)
	}
	for _, path := range []string{
		"/api/admin/api-tokens/tok-1",
		"/api/admin/api-tokens//rotate",
		"/api/admin/api-tokens/missing/rotate",
		"/api/admin/api-tokens/tok-revoked/rotate",
		"/api/admin/api-tokens/tok-other/rotate",
	} {
		w = httptest.NewRecorder()
		api.adminAPITokenByID(w, iamCtxRequest(http.MethodPost, path, "", "admin-a", "admin", "tenant-a"))
		if w.Code != http.StatusNotFound {
			t.Fatalf("rotate %q = %d %s", path, w.Code, w.Body.String())
		}
	}

	w = httptest.NewRecorder()
	api.adminAPITokenByID(w, iamCtxRequest(http.MethodPatch, "/api/admin/api-tokens/tok-1", `{"rate_limit_per_minute":30}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"rate_limit_per_minute":30`) || st.tokens["tok-1"].RateLimitPerMinute != 30 {
		t.Fatalf("patch quota = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminAPITokenByID(w, iamCtxRequest(http.MethodPatch, "/api/admin/api-tokens/tok-other", `{"rate_limit_per_minute":5}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant patch quota = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminAPITokenByID(w, iamCtxRequest(http.MethodPatch, "/api/admin/api-tokens/tok-1", `{"rate_limit_per_minute":5}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator patch quota = %d", w.Code)
	}

	w = httptest.NewRecorder()
	api.adminAPITokenByID(w, iamCtxRequest(http.MethodPost, "/api/admin/api-tokens/tok-1/rotate", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("rotate = %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Token              string  `json:"token"`
		TokenID            string  `json:"token_id"`
		Name               string  `json:"name"`
		Prefix             string  `json:"prefix"`
		Role               string  `json:"role"`
		TenantID           string  `json:"tenant_id"`
		ExpiresAt          *string `json:"expires_at"`
		RateLimitPerMinute int     `json:"rate_limit_per_minute"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resp.Token, "jn_") || len(resp.Token) < 40 || resp.TokenID != "tok-1" || resp.Name != "ci" ||
		resp.Prefix != resp.Token[:12] || resp.Role != "operator" || resp.TenantID != "tenant-a" || resp.ExpiresAt == nil ||
		resp.RateLimitPerMinute != 30 || st.tokens["tok-1"].RateLimitPerMinute != 30 {
		t.Fatalf("rotate response = %+v", resp)
	}
	if strings.Contains(w.Body.String(), "new-hash") || strings.Contains(w.Body.String(), `"token_hash"`) {
		t.Fatalf("rotate response leaked hash: %s", w.Body.String())
	}
	sum := sha256.Sum256([]byte(resp.Token))
	if st.tokens["tok-1"].TokenHash != hex.EncodeToString(sum[:]) || st.tokens["tok-1"].Prefix != resp.Prefix || st.tokens["tok-1"].TokenHash == "old-hash" {
		t.Fatalf("stored token after rotate = %+v", st.tokens["tok-1"])
	}
	last := st.audits[len(st.audits)-1]
	if len(st.audits) != 2 || last.Action != "IAM_API_TOKEN_ROTATE" ||
		!strings.Contains(last.Details, "token_id=tok-1 name=ci role=operator tenant=tenant-a prefix="+resp.Prefix) {
		t.Fatalf("rotate audit = %+v", st.audits)
	}
	if st.audits[0].Action != "IAM_API_TOKEN_QUOTA_UPDATE" || !strings.Contains(st.audits[0].Details, "rate_limit_per_minute=30") {
		t.Fatalf("quota audit = %+v", st.audits[0])
	}
}
