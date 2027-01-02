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

func TestSanitizeTextRedactionCorpus(t *testing.T) {
	pem := "-----BEGIN EC " + "PRIVATE KEY-----\nMIIEline\n-----END EC " + "PRIVATE KEY-----"
	cases := []struct {
		name, input, secret, marker string
	}{
		{"github-classic", "ghp_" + "abcdefghijklmnopqrstuvwxyz", "ghp_abcdefghijklmnopqrstuvwxyz", "[REDACTED_GITHUB_TOKEN]"},
		{"github-pat", "github_pat_" + "11ABCDEFG0123456789_abcdefghij", "github_pat_11ABCDEFG0123456789_abcdefghij", "[REDACTED_GITHUB_TOKEN]"},
		{"slack", "xoxb-" + "1234567890-abcdefghij", "xoxb-1234567890-abcdefghij", "[REDACTED_SLACK_TOKEN]"},
		{"aws-temp", "ASIA" + "IOSFODNN7EXAMPLE", "ASIAIOSFODNN7EXAMPLE", "[REDACTED_AWS_KEY]"},
		{"janus-token", "jn_" + "abcdefghijklmnopqrstuvwxyz", "jn_abcdefghijklmnopqrstuvwxyz", "[REDACTED_API_KEY]"},
		{"jwt", "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiJhbGljZSJ9." + "c2lnbmF0dXJlMTIzNDU2", "c2lnbmF0dXJlMTIzNDU2", "[REDACTED_TOKEN]"},
		{"passphrase", "passphrase=" + "letmein123", "letmein123", "[REDACTED]"},
		{"email", "bob@" + "example.org", "bob@example.org", "[REDACTED_EMAIL]"},
		{"private-key", pem, "MIIEline", "[REDACTED_PRIVATE_KEY]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := SanitizeText("prefix " + tc.input + " suffix")
			if strings.Contains(out, tc.secret) || !strings.Contains(out, tc.marker) ||
				!strings.Contains(out, "prefix ") || !strings.Contains(out, " suffix") {
				t.Fatalf("sanitized text=%q", out)
			}
		})
	}
	safe := "host-prod-01 RSA-2048 owner alice"
	if got := SanitizeText(safe); got != safe {
		t.Fatalf("clean text changed to %q", got)
	}
}

func TestSanitizeEvidenceNestedSensitiveKeysCorpus(t *testing.T) {
	raw, err := json.Marshal(map[string]any{
		"passphrase":    "phrase-" + "secret-value",
		"refresh_token": "refresh-" + "secret-value",
		"credential":    "credential-" + "secret-value",
		"cookie":        "session=" + "cookie-secret-value",
		"benign":        "RSA-2048 host-prod-01",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := SanitizeEvidence(raw)
	if !json.Valid(out) {
		t.Fatalf("sanitized evidence is not valid JSON: %s", out)
	}
	text := string(out)
	for _, secret := range []string{"phrase-secret-value", "refresh-secret-value", "credential-secret-value", "cookie-secret-value"} {
		if strings.Contains(text, secret) {
			t.Fatalf("sanitized evidence leaked %q: %s", secret, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") || !strings.Contains(text, "RSA-2048 host-prod-01") {
		t.Fatalf("sanitized evidence lost markers/benign text: %s", text)
	}
}
