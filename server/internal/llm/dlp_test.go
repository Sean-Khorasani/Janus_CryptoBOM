package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSanitizeEvidenceRedactsSecretsAndPII(t *testing.T) {
	// Construct fixture tokens by concatenation so repo secret scanners do not
	// treat the test strings as real credentials.
	sk := "sk-" + "proj-" + "1234567890abcdefghij"
	aws := "AKIA" + "IOSFODNN7EXAMPLE"
	bearer := "Bearer " + "abcdef1234567890abcdef"
	pem := "-----BEGIN RSA " + "PRIVATE KEY-----" + `\nMIIEpAIBAAKCAQEA\n` + "-----END RSA " + "PRIVATE KEY-----"
	desc := "password=" + "hunter2 owner alice@example.com"
	raw := []byte(`{
		"finding_id": "f-1",
		"asset_ref": "host-prod-01",
		"title": "Hardcoded credential",
		"description": "` + desc + `",
		"api_key": "` + sk + `",
		"aws": "` + aws + `",
		"note": "Authorization: ` + bearer + `",
		"pem": "` + pem + `",
		"token_like": "prefix ` + sk + ` suffix",
		"nested": {"client_secret": "topsecretvalue", "safe": "RSA-2048"}
	}`)
	out := SanitizeEvidence(raw)
	if !json.Valid(out) {
		t.Fatalf("sanitized evidence is not valid JSON: %s", out)
	}
	text := string(out)
	for _, secret := range []string{
		"hunter2", "alice@example.com", "sk-proj-1234567890abcdefghij",
		"AKIAIOSFODNN7EXAMPLE", "abcdef1234567890abcdef", "MIIEpAIBAAKCAQEA",
		"topsecretvalue",
	} {
		if strings.Contains(text, secret) {
			t.Fatalf("sanitized evidence leaked %q: %s", secret, text)
		}
	}
	for _, want := range []string{
		"[REDACTED_PRIVATE_KEY]", "[REDACTED_API_KEY]", "[REDACTED_AWS_KEY]",
		"[REDACTED_EMAIL]", "[REDACTED]", "host-prod-01", "RSA-2048",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("sanitized evidence missing %q: %s", want, text)
		}
	}
}

func TestSanitizeEvidenceNonJSONFallback(t *testing.T) {
	out := string(SanitizeEvidence([]byte("password=" + "letmein contact bob@example.org")))
	if strings.Contains(out, "letmein") || strings.Contains(out, "bob@example.org") {
		t.Fatalf("non-JSON fallback leaked secret/PII: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "[REDACTED_EMAIL]") {
		t.Fatalf("non-JSON fallback missing markers: %s", out)
	}
	if SanitizeEvidence(nil) != nil {
		t.Fatal("nil evidence should stay nil")
	}
}

func TestPromptDryRunAppliesDLPGuard(t *testing.T) {
	res, err := RenderPromptDryRun(VerdictPromptName, []byte(`{"description":"token=`+"supersecretvalue"+` alice@example.com"}`))
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if strings.Contains(res.User, "supersecretvalue") || strings.Contains(res.User, "alice@example.com") {
		t.Fatalf("dry-run prompt leaked secret/PII: %s", res.User)
	}
	if !strings.Contains(res.User, "[REDACTED]") || !strings.Contains(res.User, "[REDACTED_EMAIL]") {
		t.Fatalf("dry-run prompt missing redaction markers: %s", res.User)
	}
}
