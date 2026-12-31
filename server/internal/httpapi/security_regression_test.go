package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type findingStatusMockStore struct {
	handlerMockStore
	findingID string
	status    string
	actor     string
	audits    []*store.AuditLog
}

func (m *findingStatusMockStore) FindingTenant(_ context.Context, _ string) (string, error) {
	return "acme", nil
}

func (m *findingStatusMockStore) UpdateFindingStatus(_ context.Context, findingID, status, updatedBy string) error {
	m.findingID, m.status, m.actor = findingID, status, updatedBy
	return nil
}

func (m *findingStatusMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, al)
	return nil
}

func TestFindingStatusRequiresWriteRole(t *testing.T) {
	mock := &findingStatusMockStore{}
	api := &API{store: mock, wsHub: ws.New()}
	req := httptest.NewRequest(http.MethodPut, "/api/findings/f1/status", strings.NewReader(`{"status":"remediated"}`))
	req = req.WithContext(context.WithValue(req.Context(), RoleContextKey, "viewer"))
	rr := httptest.NewRecorder()
	api.findingsDispatch(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("viewer status = %d, want 403", rr.Code)
	}
	if mock.status != "" {
		t.Fatal("viewer must not update finding status")
	}
}

func TestFindingStatusDerivesActorFromSession(t *testing.T) {
	mock := &findingStatusMockStore{}
	api := &API{store: mock, wsHub: ws.New()}
	req := httptest.NewRequest(http.MethodPut, "/api/findings/f1/status", strings.NewReader(`{"status":"remediated","updated_by":"forged-user"}`))
	ctx := context.WithValue(req.Context(), RoleContextKey, "operator")
	ctx = context.WithValue(ctx, UserContextKey, "alice")
	ctx = context.WithValue(ctx, TenantContextKey, "acme")
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()
	api.findingsDispatch(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if mock.findingID != "f1" || mock.status != "remediated" || mock.actor != "alice" {
		t.Fatalf("unexpected update: id=%q status=%q actor=%q", mock.findingID, mock.status, mock.actor)
	}
	if len(mock.audits) != 1 || mock.audits[0].Username != "alice" || mock.audits[0].Action != "FINDING_STATUS_UPDATE" {
		t.Fatalf("expected audit with actor alice, got %+v", mock.audits)
	}
	var body map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["updated_by"] != "alice" {
		t.Fatalf("updated_by = %q, want alice (forged body must be ignored)", body["updated_by"])
	}
}

func TestAuthMiddlewareProtectsAgentHeartbeatAndDiagnostics(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler := AuthMiddleware(secret, secret, false, nil, nil)(next)
	host := "host-1"
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(host))
	token := hex.EncodeToString(mac.Sum(nil))

	for _, path := range []string{"/api/agent/heartbeat", "/api/agent/diagnostics"} {
		req := httptest.NewRequest(http.MethodPost, path+"?host_uuid="+host, strings.NewReader(`{"host_uuid":"host-1"}`))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token status = %d, want 401", path, rr.Code)
		}

		req = httptest.NewRequest(http.MethodPost, path+"?host_uuid="+host, strings.NewReader(`{"host_uuid":"host-1"}`))
		req.Header.Set("X-Janus-Agent-Token", token)
		rr = httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s with valid token status = %d, want 200", path, rr.Code)
		}
	}
	// GET diagnostics remains a dashboard (JWT) route, so agent token must not pass it.
	req := httptest.NewRequest(http.MethodGet, "/api/agent/diagnostics?host_uuid="+host, nil)
	req.Header.Set("X-Janus-Agent-Token", token)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET diagnostics with agent token status = %d, want 401", rr.Code)
	}
}

func TestLiveAndReadyzEndpoints(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	req := httptest.NewRequest(http.MethodGet, "/api/livez", nil)
	rr := httptest.NewRecorder()
	api.livez(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("livez = %d", rr.Code)
	}
	mock := &handlerMockStore{pingErr: errDBDown}
	api = newTestAPI(mock)
	rr = httptest.NewRecorder()
	api.readyz(rr, httptest.NewRequest(http.MethodGet, "/api/readyz", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz with DB down = %d, want 503", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "connection refused") {
		t.Fatalf("readyz leaked DB error: %s", rr.Body.String())
	}
}

func TestPanicRecoveryReturnsSanitized500(t *testing.T) {
	h := panicRecovery(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom-secret") }))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/x", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "boom-secret") {
		t.Fatalf("panic detail leaked: %s", rr.Body.String())
	}
}

func TestSecurityHeadersApplied(t *testing.T) {
	handler := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if rr.Header().Get(h) == "" {
			t.Errorf("missing %s header", h)
		}
	}
}

func TestLLMProxyDisabledByCapabilityMode(t *testing.T) {
	mock := &handlerMockStore{}
	api := &API{store: mock, cfg: config.Config{LLM: config.LLMConfig{
		BaseURL:        "https://example.com/v1",
		CapabilityMode: "disabled",
	}}}
	req := httptest.NewRequest(http.MethodPost, "/api/llm/proxy", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	api.llmProxy(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 when LLM capability disabled", rr.Code)
	}
}

func TestLLMProxyAdminPassthroughAndAudit(t *testing.T) {
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	t.Setenv("JANUS_TEST_LLM_KEY", "test-key")
	cfg := config.Config{LLM: config.LLMConfig{
		BaseURL:        upstream.URL,
		APIKeyEnv:      "JANUS_TEST_LLM_KEY",
		CapabilityMode: "analysis_only",
		TimeoutSeconds: 5,
	}}
	api := &API{store: &handlerMockStore{}, cfg: cfg, wsHub: ws.New()}
	req := httptest.NewRequest(http.MethodPost, "/api/llm/proxy", strings.NewReader(`{"model":"x"}`))
	req = req.WithContext(context.WithValue(req.Context(), UserContextKey, "op"))
	rr := httptest.NewRecorder()
	api.llmProxy(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if gotAuth != "Bearer test-key" {
		t.Fatalf("auth header = %q", gotAuth)
	}
	if !strings.Contains(rr.Body.String(), `"ok":true`) {
		t.Fatalf("response body = %q", rr.Body.String())
	}
}
