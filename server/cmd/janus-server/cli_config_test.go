package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateServerConfigSummaryAndPanicRecovery(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", strings.Repeat("k", 32))
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_CONFIG_FILE", "")
	t.Setenv("JANUS_AGENT_AUTH_MODE", "shared")
	t.Setenv("JANUS_REQUIRE_TLS", "true")
	t.Setenv("JANUS_REQUIRE_MTLS", "false")
	t.Setenv("JANUS_LLM_BASE_URL", "")
	cfg, err := validateServerConfig()
	if err != nil {
		t.Fatalf("valid config error: %v", err)
	}
	summary := summarizeValidatedConfig(cfg)
	if !summary.OK || summary.AgentAuthMode != "shared" || !summary.RequireTLS || summary.RequireMTLS {
		t.Fatalf("summary = %+v", summary)
	}
	data, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"ok":true`) || strings.Contains(string(data), strings.Repeat("k", 32)) {
		t.Fatalf("summary JSON = %s", data)
	}

	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "short")
	if _, err := validateServerConfig(); err == nil || !strings.Contains(err.Error(), "JANUS_COMMAND_SIGNING_KEY must be at least 16 bytes") {
		t.Fatalf("short key err = %v", err)
	}
}
