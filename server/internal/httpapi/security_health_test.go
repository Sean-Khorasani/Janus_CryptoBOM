package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/config"
)

func securityHealthChecks(t *testing.T, resp securityHealthResponse) map[string]securityHealthCheck {
	t.Helper()
	out := map[string]securityHealthCheck{}
	for _, c := range resp.Checks {
		out[c.Key] = c
	}
	return out
}

func TestSecurityHealthReportsFallbacksAndRedactsSecrets(t *testing.T) {
	secret := "do-not-leak-command-signing-key-material"
	api := &API{cfg: config.Config{
		CommandSigningKey:   []byte(secret),
		JWTSecret:           []byte(secret), // fallback
		SecretEncryptionKey: []byte(secret), // fallback
		AgentAuthMode:       "shared",
		LLM:                 config.LLMConfig{Enabled: true, CapabilityMode: "analysis_only", APIKeyValue: "sk-do-not-leak-llm-key"},
	}}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.adminSecurityHealth))
	req := iamCtxRequest(http.MethodGet, "/api/admin/security-health", "", "admin1", "admin", "acme")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "sk-do-not-leak-llm-key") {
		t.Fatalf("security health leaked secret material: %s", rec.Body.String())
	}
	var resp securityHealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "attention" {
		t.Fatalf("status = %q, want attention", resp.Status)
	}
	checks := securityHealthChecks(t, resp)
	if !checks["command_signing_key"].Configured || checks["command_signing_key"].Status != "ok" {
		t.Fatalf("command signing key check = %+v", checks["command_signing_key"])
	}
	if checks["jwt_secret"].Status != "warning" || !strings.Contains(checks["jwt_secret"].Detail, "fallback") {
		t.Fatalf("jwt fallback check = %+v", checks["jwt_secret"])
	}
	if checks["secret_encryption_key"].Status != "warning" || !strings.Contains(checks["secret_encryption_key"].Detail, "fallback") {
		t.Fatalf("encryption fallback check = %+v", checks["secret_encryption_key"])
	}
	if checks["llm_provider"].Status != "ok" || !strings.Contains(checks["llm_provider"].Detail, "environment") {
		t.Fatalf("llm check = %+v", checks["llm_provider"])
	}
	if checks["transport_tls"].Configured || checks["transport_tls"].Status != "warning" {
		t.Fatalf("tls check = %+v", checks["transport_tls"])
	}
	joined := strings.Join(resp.Warnings, "\n")
	for _, want := range []string{"JANUS_JWT_SECRET", "JANUS_SECRET_ENCRYPTION_KEY", "agent transport TLS"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings missing %q: %s", want, joined)
		}
	}
	if len(resp.RotationGuide) < 6 {
		t.Fatalf("rotation guide entries = %d", len(resp.RotationGuide))
	}
	for _, item := range resp.RotationGuide {
		if item.Key == "" || item.Environment == "" || item.Notes == "" {
			t.Errorf("incomplete rotation guide item: %+v", item)
		}
	}

	// Viewer cannot read the admin-only endpoint.
	viewerRec := httptest.NewRecorder()
	h.ServeHTTP(viewerRec, iamCtxRequest(http.MethodGet, "/api/admin/security-health", "", "v", "viewer", "acme"))
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("viewer status = %d, want 403", viewerRec.Code)
	}
	// POST is not allowed.
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, iamCtxRequest(http.MethodPost, "/api/admin/security-health", "{}", "admin1", "admin", "acme"))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", postRec.Code)
	}
}

func TestSecurityHealthHealthyConfig(t *testing.T) {
	api := &API{cfg: config.Config{
		CommandSigningKey:   []byte("command-key-aaaaaaaaaaaaaaaaaaaaaa"),
		JWTSecret:           []byte("jwt-secret-bbbbbbbbbbbbbbbbbbbbbbbbbb"),
		SecretEncryptionKey: []byte("encryption-ccccccccccccccccccccccccc"),
		AgentAuthMode:       "per-agent",
		AgentKeyMaster:      []byte("master-dddddddddddddddddddddddddd"),
		RequireTLS:          true,
		RequireMTLS:         true,
		TLSCertFile:         "/run/secrets/tls.crt",
		TLSKeyFile:          "/run/secrets/tls.key",
		ClientCAFile:        "/run/secrets/ca.crt",
		MetricsAddr:         "127.0.0.1:9090",
		MetricsToken:        "metrics-token-eeeeeeeeeeeeeeeeeee",
	}}
	resp := buildSecurityHealth(api.cfg)
	if resp.Status != "ok" || len(resp.Warnings) != 0 {
		t.Fatalf("healthy config status=%s warnings=%v", resp.Status, resp.Warnings)
	}
	checks := securityHealthChecks(t, resp)
	if checks["command_signing_key"].Status != "ok" || checks["jwt_secret"].Status != "ok" ||
		checks["secret_encryption_key"].Status != "ok" || checks["agent_key_master"].Status != "ok" ||
		checks["transport_tls"].Status != "ok" || checks["disable_auth"].Status != "ok" ||
		checks["metrics_listener"].Status != "ok" {
		t.Fatalf("healthy checks = %+v", checks)
	}
}
