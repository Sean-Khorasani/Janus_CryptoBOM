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
		// Common API key prefixes (OpenAI/Stripe-style and AWS access key ids).
		{regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b`), "[REDACTED_API_KEY]"},
		{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "[REDACTED_AWS_KEY]"},
		// key=value / key: value secrets.
		{regexp.MustCompile(`(?i)(["']?(?:password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|access[_-]?key)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}"']+)`), `$1"[REDACTED]"`},
		// Email addresses (PII).
		{regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`), "[REDACTED_EMAIL]"},
	}
	sensitiveKeyRe = regexp.MustCompile(`(?i)^(password|passwd|pwd|secret|token|authorization|api[_-]?key|client[_-]?secret|access[_-]?key|private[_-]?key|.*_(secret|token|password|api_key|access_key|private_key))$`)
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
