package httpapi

import (
	"bytes"
	"fmt"
	"net/http"

	"github.com/janus-cbom/janus/server/internal/config"
)

// adminSecurityHealth reports the configuration health of server secrets and
// transport security without exposing any secret material. It helps operators
// verify that dedicated JWT/encryption keys and TLS/mTLS are configured before
// rotating credentials.

type securityHealthCheck struct {
	Key        string `json:"key"`
	Label      string `json:"label"`
	Status     string `json:"status"` // ok | warning | critical | info
	Configured bool   `json:"configured"`
	Detail     string `json:"detail"`
}

type securityHealthItem struct {
	Key         string `json:"key"`
	Environment string `json:"environment"`
	Notes       string `json:"notes"`
}

type securityHealthResponse struct {
	Status        string                `json:"status"` // ok | attention
	Checks        []securityHealthCheck `json:"checks"`
	Warnings      []string              `json:"warnings"`
	RotationGuide []securityHealthItem  `json:"rotation_guide"`
}

func buildSecurityHealth(cfg config.Config) securityHealthResponse {
	resp := securityHealthResponse{
		Status:        "ok",
		Checks:        []securityHealthCheck{},
		Warnings:      []string{},
		RotationGuide: []securityHealthItem{},
	}
	add := func(check securityHealthCheck, warnings ...string) {
		resp.Checks = append(resp.Checks, check)
		resp.Warnings = append(resp.Warnings, warnings...)
	}
	warn := func(msg string) {
		resp.Warnings = append(resp.Warnings, msg)
		if resp.Status == "ok" {
			resp.Status = "attention"
		}
	}

	cmdKey := len(cfg.CommandSigningKey) > 0
	if cmdKey {
		add(securityHealthCheck{Key: "command_signing_key", Label: "Command signing key", Status: "ok", Configured: true,
			Detail: "Configured (required, HMAC command signing and agent tokens)"})
	} else {
		add(securityHealthCheck{Key: "command_signing_key", Label: "Command signing key", Status: "critical", Configured: false,
			Detail: "Missing; server requires JANUS_COMMAND_SIGNING_KEY(_FILE)"})
		warn("command signing key is not configured")
	}

	jwtConfigured := len(cfg.JWTSecret) > 0
	jwtSeparate := jwtConfigured && cmdKey && !bytes.Equal(cfg.JWTSecret, cfg.CommandSigningKey)
	if jwtConfigured && jwtSeparate {
		add(securityHealthCheck{Key: "jwt_secret", Label: "JWT session secret", Status: "ok", Configured: true,
			Detail: "Dedicated JWT signing secret configured"})
	} else if jwtConfigured {
		add(securityHealthCheck{Key: "jwt_secret", Label: "JWT session secret", Status: "warning", Configured: true,
			Detail: "JWT signatures use the command signing key fallback"})
		warn("JWT session secret falls back to JANUS_COMMAND_SIGNING_KEY; set a distinct JANUS_JWT_SECRET(_FILE)")
	} else {
		add(securityHealthCheck{Key: "jwt_secret", Label: "JWT session secret", Status: "critical", Configured: false,
			Detail: "Not configured"})
		warn("JWT session secret is not configured")
	}

	encConfigured := len(cfg.SecretEncryptionKey) > 0
	encSeparate := encConfigured && cmdKey && !bytes.Equal(cfg.SecretEncryptionKey, cfg.CommandSigningKey)
	if encConfigured && encSeparate {
		add(securityHealthCheck{Key: "secret_encryption_key", Label: "Tenant secret encryption key (KEK)", Status: "ok", Configured: true,
			Detail: "Dedicated AES-256-GCM KEK configured for tenant LLM API keys"})
	} else if encConfigured {
		add(securityHealthCheck{Key: "secret_encryption_key", Label: "Tenant secret encryption key (KEK)", Status: "warning", Configured: true,
			Detail: "Tenant secret KEK uses the command signing key fallback"})
		warn("tenant secret encryption key falls back to JANUS_COMMAND_SIGNING_KEY; set a distinct JANUS_SECRET_ENCRYPTION_KEY(_FILE)")
	} else {
		add(securityHealthCheck{Key: "secret_encryption_key", Label: "Tenant secret encryption key (KEK)", Status: "warning", Configured: false,
			Detail: "Not configured; tenant LLM API key storage will fall back or be unavailable"})
		warn("tenant secret encryption key is not configured")
	}

	agentKey := len(cfg.AgentKeyMaster) > 0
	if cfg.AgentAuthMode == "per-agent" {
		if agentKey {
			add(securityHealthCheck{Key: "agent_key_master", Label: "Per-agent key master", Status: "ok", Configured: true,
				Detail: "Per-agent auth mode with master key configured"})
		} else {
			add(securityHealthCheck{Key: "agent_key_master", Label: "Per-agent key master", Status: "critical", Configured: false,
				Detail: "Per-agent auth mode requires JANUS_AGENT_KEY_MASTER(_FILE)"})
			warn("per-agent auth mode is enabled without an agent key master")
		}
	} else if agentKey {
		add(securityHealthCheck{Key: "agent_key_master", Label: "Per-agent key master", Status: "ok", Configured: true,
			Detail: "Configured; agent auth mode is " + defaultString(cfg.AgentAuthMode, "shared")})
	} else {
		add(securityHealthCheck{Key: "agent_key_master", Label: "Per-agent key master", Status: "info", Configured: false,
			Detail: "Not configured; agent auth mode is " + defaultString(cfg.AgentAuthMode, "shared")})
	}

	tlsCert := cfg.TLSCertFile != ""
	tlsKey := cfg.TLSKeyFile != ""
	if tlsCert && tlsKey && cfg.RequireTLS {
		status := "ok"
		if !cfg.RequireMTLS {
			status = "warning"
			warn("mTLS is not required for agent transport; set JANUS_REQUIRE_MTLS=true and JANUS_CLIENT_CA_FILE for production")
		}
		detail := "gRPC TLS enabled and required"
		if cfg.ClientCAFile != "" {
			detail += "; client CA configured"
		}
		add(securityHealthCheck{Key: "transport_tls", Label: "Agent transport TLS/mTLS", Status: status, Configured: true, Detail: detail})
	} else if tlsCert && tlsKey {
		add(securityHealthCheck{Key: "transport_tls", Label: "Agent transport TLS/mTLS", Status: "warning", Configured: true,
			Detail: "TLS certificate/key configured but JANUS_REQUIRE_TLS is not enforced"})
		warn("JANUS_REQUIRE_TLS is not enforced; production deployments should require TLS for the agent transport")
	} else if cfg.RequireTLS {
		add(securityHealthCheck{Key: "transport_tls", Label: "Agent transport TLS/mTLS", Status: "critical", Configured: false,
			Detail: "JANUS_REQUIRE_TLS is set but certificate/key files are missing"})
		warn("JANUS_REQUIRE_TLS is set without TLS certificate/key files")
	} else {
		add(securityHealthCheck{Key: "transport_tls", Label: "Agent transport TLS/mTLS", Status: "warning", Configured: false,
			Detail: "No agent transport TLS configured (loopback/development only)"})
		warn("agent transport TLS is not configured")
	}
	if cfg.AllowInsecureGRPC {
		add(securityHealthCheck{Key: "allow_insecure_grpc", Label: "Plaintext gRPC override", Status: "warning", Configured: true,
			Detail: "JANUS_ALLOW_INSECURE_GRPC is enabled"})
		warn("JANUS_ALLOW_INSECURE_GRPC is enabled; disable in production")
	}
	if cfg.DisableAuth {
		add(securityHealthCheck{Key: "disable_auth", Label: "Authentication", Status: "warning", Configured: true,
			Detail: "JANUS_DISABLE_AUTH is enabled; API authentication is bypassed"})
		warn("JANUS_DISABLE_AUTH is enabled; never use this in production")
	} else {
		add(securityHealthCheck{Key: "disable_auth", Label: "Authentication", Status: "ok", Configured: true,
			Detail: "API authentication enabled"})
	}

	llmKey := cfg.LLM.APIKey() != ""
	llmKeySource := "unset"
	if llmKey {
		if cfg.LLM.APIKeyFile != "" {
			llmKeySource = "file"
		} else {
			llmKeySource = "environment"
		}
	}
	if cfg.LLM.Enabled && cfg.LLM.CapabilityMode != "disabled" {
		status := "ok"
		detail := "Provider configured; API key source: " + llmKeySource
		if !llmKey {
			status = "warning"
			detail = "LLM provider enabled but API key is not configured"
			warn("LLM provider is enabled without an API key; requests will fail closed")
		}
		add(securityHealthCheck{Key: "llm_provider", Label: "LLM provider", Status: status, Configured: llmKey, Detail: detail})
	} else {
		add(securityHealthCheck{Key: "llm_provider", Label: "LLM provider", Status: "info", Configured: llmKey,
			Detail: "LLM capability disabled; API key source: " + llmKeySource})
	}

	metricsProtected := cfg.MetricsToken != ""
	if cfg.MetricsAddr != "" {
		add(securityHealthCheck{Key: "metrics_listener", Label: "Metrics exposure", Status: map[bool]string{true: "ok", false: "warning"}[metricsProtected],
			Configured: true, Detail: fmt.Sprintf("Dedicated listener %s; bearer token %s", cfg.MetricsAddr, configuredWord(metricsProtected))})
		if !metricsProtected {
			warn("JANUS_METRICS_ADDR is set without JANUS_METRICS_TOKEN; protect the metrics listener at the network layer")
		}
	} else {
		status := "ok"
		if cfg.MetricsToken == "" {
			status = "info"
		}
		add(securityHealthCheck{Key: "metrics_listener", Label: "Metrics exposure", Status: status, Configured: metricsProtected,
			Detail: "Metrics served on the API listener; " + map[bool]string{true: "token required", false: "no bearer token configured"}[metricsProtected]})
	}

	resp.RotationGuide = append(resp.RotationGuide,
		securityHealthItem{Key: "command_signing_key", Environment: "JANUS_COMMAND_SIGNING_KEY / JANUS_COMMAND_SIGNING_KEY_FILE",
			Notes: "Rotating invalidates buffered commands signed with the old key (they fail HMAC and are rejected); drain or re-issue."},
		securityHealthItem{Key: "jwt_secret", Environment: "JANUS_JWT_SECRET / JANUS_JWT_SECRET_FILE",
			Notes: "Rotating invalidates existing dashboard sessions; all users must log in again."},
		securityHealthItem{Key: "secret_encryption_key", Environment: "JANUS_SECRET_ENCRYPTION_KEY / JANUS_SECRET_ENCRYPTION_KEY_FILE",
			Notes: "Encrypts tenant LLM API keys; rotating requires re-entering tenant secrets."},
		securityHealthItem{Key: "agent_key_master", Environment: "JANUS_AGENT_KEY_MASTER / JANUS_AGENT_KEY_MASTER_FILE",
			Notes: "Per-agent key derivation; rotate with agent re-enrollment."},
		securityHealthItem{Key: "llm_api_key", Environment: "JANUS_LLM_API_KEY / JANUS_LLM_API_KEY_FILE",
			Notes: "Replace on the secret schedule, restart replicas and recalibrate on model changes."},
		securityHealthItem{Key: "database_url", Environment: "JANUS_DATABASE_URL / JANUS_DATABASE_URL_FILE",
			Notes: "Rotate the PostgreSQL password during a maintenance window and restart replicas."},
		securityHealthItem{Key: "local_passwords", Environment: "JANUS_<ROLE>_PASSWORD(_FILE) / JANUS_<ROLE>_PASSWORD_HASH_FILE",
			Notes: "Use the admin user API or change-password; password changes revoke existing sessions."},
		securityHealthItem{Key: "tls_certificates", Environment: "JANUS_TLS_CERT_FILE / JANUS_TLS_KEY_FILE / JANUS_CLIENT_CA_FILE",
			Notes: "Renew before expiry; deploy atomically and reload/restart with verified chains."},
	)
	return resp
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func configuredWord(ok bool) string {
	if ok {
		return "configured"
	}
	return "not configured"
}

func (a *API) adminSecurityHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, buildSecurityHealth(a.cfg))
}
