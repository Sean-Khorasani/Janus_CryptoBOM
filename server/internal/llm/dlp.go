package llm

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// DLP guard for outbound LLM evidence (JT-049/JT-055): bounded evidence is
// metadata-only by convention, but operators can still paste secrets or PII
// into finding descriptions/evidence. Redact common secret and PII patterns
// before anything is placed in a provider request or prompt dry-run preview.

var (
	privateKeyBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	dlpRules          = []struct {
		re          *regexp.Regexp
		replacement string
	}{
		// Authorization bearer tokens.
		{regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`), "Bearer [REDACTED]"},
		// Common API key prefixes (OpenAI/Stripe-style, AWS access key ids,
		// GitHub/Slack tokens and Janus API tokens).
		{regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b`), "[REDACTED_API_KEY]"},
		{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "[REDACTED_AWS_KEY]"},
		{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`), "[REDACTED_GITHUB_TOKEN]"},
		{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`), "[REDACTED_GITHUB_TOKEN]"},
		{regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), "[REDACTED_SLACK_TOKEN]"},
		{regexp.MustCompile(`\bjn_[A-Za-z0-9_-]{16,}\b`), "[REDACTED_API_KEY]"},
		{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "[REDACTED_TOKEN]"},
		// key=value / key: value secrets.
		{regexp.MustCompile(`(?i)(["']?(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|api[_-]?key|access[_-]?key|credential|credentials|cookie|session[_-]?id)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}"']+)`), `$1"[REDACTED]"`},
		// Email addresses (PII).
		{regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`), "[REDACTED_EMAIL]"},
	}
	sensitiveKeyRe = regexp.MustCompile(`(?i)^(password|passwd|pwd|passphrase|secret|token|access[_-]?token|refresh[_-]?token|authorization|api[_-]?key|client[_-]?secret|access[_-]?key|credential|credentials|cookie|session[_-]?id|private[_-]?key|.*_(secret|token|password|passphrase|api_key|access_key|private_key))$`)
)

func sanitizeDLPString(s string) string {
	out := privateKeyBlockRe.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	for _, rule := range dlpRules {
		out = rule.re.ReplaceAllString(out, rule.replacement)
	}
	return out
}

func sanitizeDLPValue(v any) any {
	switch x := v.(type) {
	case string:
		return sanitizeDLPString(x)
	case []any:
		for i := range x {
			x[i] = sanitizeDLPValue(x[i])
		}
		return x
	case map[string]any:
		for k, val := range x {
			if sensitiveKeyRe.MatchString(k) {
				if _, ok := val.(string); ok {
					x[k] = "[REDACTED]"
					continue
				}
			}
			x[k] = sanitizeDLPValue(val)
		}
		return x
	default:
		return v
	}
}

// SanitizeText redacts secrets/PII from a plain-text string using the same DLP
// patterns as evidence sanitization.
func SanitizeText(s string) string {
	return sanitizeDLPString(s)
}

// SanitizeEvidence redacts secrets/PII from JSON evidence while preserving the
// JSON structure. Non-JSON input falls back to string-level redaction.
func SanitizeEvidence(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw
	}
	var parsed any
	if err := json.Unmarshal(trimmed, &parsed); err == nil {
		out, err := json.Marshal(sanitizeDLPValue(parsed))
		if err == nil {
			return out
		}
	}
	return []byte(sanitizeDLPString(strings.TrimSpace(string(raw))))
}
