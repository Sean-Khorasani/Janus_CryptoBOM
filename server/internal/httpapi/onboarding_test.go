package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/oidc"
	"github.com/janus-cbom/janus/server/internal/store"
)

type onboardingMockStore struct {
	*handlerMockStore
	oidcCfg     *oidc.Config
	oidcErr     error
	overview    *store.Overview
	overviewErr error
	chain       *store.AuditChainResult
	chainErr    error
}

func (m *onboardingMockStore) GetOIDCConfig(_ context.Context, _ string) (*oidc.Config, error) {
	if m.oidcErr != nil {
		return nil, m.oidcErr
	}
	if m.oidcCfg == nil {
		return nil, pgx.ErrNoRows
	}
	c := *m.oidcCfg
	return &c, nil
}

func (m *onboardingMockStore) Overview(_ context.Context, _ string) (*store.Overview, error) {
	if m.overviewErr != nil {
		return nil, m.overviewErr
	}
	if m.overview == nil {
		return &store.Overview{}, nil
	}
	return m.overview, nil
}

func (m *onboardingMockStore) VerifyAuditChain(_ context.Context) (*store.AuditChainResult, error) {
	if m.chainErr != nil {
		return nil, m.chainErr
	}
	if m.chain == nil {
		return &store.AuditChainResult{Valid: true, EntriesChecked: 1}, nil
	}
	return m.chain, nil
}

func healthyOnboardingConfig() config.Config {
	return config.Config{
		CommandSigningKey:   []byte("cmd-signing-secret-value"),
		JWTSecret:           []byte("jwt-session-secret-value"),
		SecretEncryptionKey: []byte("tenant-kek-secret-value"),
		AgentKeyMaster:      []byte("agent-master-secret-value"),
		AgentAuthMode:       "per-agent",
		TLSCertFile:         "/run/secrets/tls.crt",
		TLSKeyFile:          "/run/secrets/tls.key",
		RequireTLS:          true,
		RequireMTLS:         true,
		ClientCAFile:        "/run/secrets/client-ca.crt",
		MetricsAddr:         "127.0.0.1:9100",
		MetricsToken:        "metrics-bearer-secret-value",
	}
}

func findOnboardingStep(t *testing.T, resp onboardingResponse, id string) onboardingStep {
	t.Helper()
	for _, step := range resp.Steps {
		if step.ID == id {
			return step
		}
	}
	t.Fatalf("step %q missing from %+v", id, resp.Steps)
	return onboardingStep{}
}

func decodeOnboarding(t *testing.T, w *httptest.ResponseRecorder) onboardingResponse {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var resp onboardingResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode onboarding response: %v (%s)", err, w.Body.String())
	}
	return resp
}

func TestAdminOnboardingStatusHealthyChecklist(t *testing.T) {
	base := &handlerMockStore{}
	st := &onboardingMockStore{
		handlerMockStore: base,
		oidcCfg: &oidc.Config{
			TenantID: "tenant-a", Enabled: true,
			IssuerURL: "https://issuer.example.com", ClientID: "janus",
			ClientSecret: "oidc-client-secret-value",
			RedirectURL:  "https://janus.example.com/api/auth/oidc/callback",
			DefaultRole:  "viewer",
		},
		overview: &store.Overview{Assets: 3},
		chain:    &store.AuditChainResult{Valid: true, EntriesChecked: 12},
	}
	api := &API{store: st, cfg: healthyOnboardingConfig()}
	handler := RequireRole([]string{"admin"})(http.HandlerFunc(api.adminOnboardingStatus))

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/admin/onboarding-status", "", "admin-a", "admin", "tenant-a"))
	resp := decodeOnboarding(t, w)
	if resp.TenantID != "tenant-a" || !resp.Ready || resp.Completed != 6 || resp.Total != 6 {
		t.Fatalf("unexpected summary: %+v", resp)
	}
	for _, id := range []string{"database", "secrets", "transport_tls", "identity", "agents", "audit"} {
		if step := findOnboardingStep(t, resp, id); step.Status != "complete" {
			t.Fatalf("step %s = %s (%s), want complete", id, step.Status, step.Detail)
		}
	}
	agentStep := findOnboardingStep(t, resp, "agents")
	if !strings.Contains(agentStep.Detail, "3 managed agent") || agentStep.Action != "#admin-enrollment-heading" {
		t.Fatalf("agent step = %+v", agentStep)
	}
	if idStep := findOnboardingStep(t, resp, "identity"); idStep.Optional {
		t.Fatalf("configured identity should not be optional: %+v", idStep)
	}
	body := w.Body.String()
	for _, secret := range []string{
		"cmd-signing-secret-value", "jwt-session-secret-value", "tenant-kek-secret-value",
		"agent-master-secret-value", "metrics-bearer-secret-value", "oidc-client-secret-value",
	} {
		if strings.Contains(body, secret) {
			t.Fatalf("onboarding response leaked secret %q: %s", secret, body)
		}
	}

	// Only admins can read the onboarding checklist.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/admin/onboarding-status", "", "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer status = %d, want 403", w.Code)
	}
	// Method guard runs inside the handler after role enforcement.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/admin/onboarding-status", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", w.Code)
	}
}

func TestAdminOnboardingStatusWarningsAndPendingSteps(t *testing.T) {
	base := &handlerMockStore{}
	st := &onboardingMockStore{
		handlerMockStore: base,
		chain:            &store.AuditChainResult{Valid: false, BrokenAtLogID: "log-5", Reason: "hash mismatch"},
	}
	api := &API{store: st, cfg: config.Config{CommandSigningKey: []byte("only-cmd-secret-value")}}
	w := httptest.NewRecorder()
	api.adminOnboardingStatus(w, iamCtxRequest(http.MethodGet, "/api/admin/onboarding-status", "", "admin-a", "admin", "tenant-a"))
	resp := decodeOnboarding(t, w)
	if resp.Ready || resp.Completed != 1 || resp.Total != 6 {
		t.Fatalf("unexpected summary: %+v", resp)
	}
	want := map[string]string{
		"database": "complete", "secrets": "attention", "transport_tls": "attention",
		"identity": "optional", "agents": "pending", "audit": "attention",
	}
	for id, status := range want {
		if step := findOnboardingStep(t, resp, id); step.Status != status {
			t.Fatalf("step %s = %s, want %s (%+v)", id, step.Status, status, step)
		}
	}
	if step := findOnboardingStep(t, resp, "identity"); !step.Optional {
		t.Fatalf("unconfigured identity should be optional: %+v", step)
	}
	if step := findOnboardingStep(t, resp, "agents"); step.Status != "pending" || !strings.Contains(step.Detail, "No managed agents") {
		t.Fatalf("agent pending step = %+v", step)
	}
	if step := findOnboardingStep(t, resp, "audit"); !strings.Contains(step.Detail, "log-5") {
		t.Fatalf("audit step should identify broken entry: %+v", step)
	}
	if strings.Contains(w.Body.String(), "only-cmd-secret-value") {
		t.Fatalf("response leaked signing key: %s", w.Body.String())
	}
}

func TestAdminOnboardingStatusStoreErrorsDegradeSafely(t *testing.T) {
	base := &handlerMockStore{pingErr: errors.New("dial tcp 10.0.0.5:5432: connection refused")}
	st := &onboardingMockStore{
		handlerMockStore: base,
		oidcErr:          errors.New("oidc query failed"),
		overviewErr:      errors.New("overview query failed"),
		chainErr:         errors.New("audit query failed"),
	}
	api := &API{store: st, cfg: config.Config{CommandSigningKey: []byte("cmd-secret")}}
	w := httptest.NewRecorder()
	api.adminOnboardingStatus(w, iamCtxRequest(http.MethodGet, "/api/admin/onboarding-status", "", "admin-a", "admin", "tenant-a"))
	resp := decodeOnboarding(t, w)
	if resp.Ready {
		t.Fatalf("checklist must not be ready when checks fail: %+v", resp)
	}
	for _, id := range []string{"database", "identity", "agents", "audit"} {
		if step := findOnboardingStep(t, resp, id); step.Status != "attention" {
			t.Fatalf("step %s = %s, want attention (%+v)", id, step.Status, step)
		}
	}
	if strings.Contains(w.Body.String(), "10.0.0.5") || strings.Contains(w.Body.String(), "query failed") {
		t.Fatalf("store error details leaked in response: %s", w.Body.String())
	}
}
