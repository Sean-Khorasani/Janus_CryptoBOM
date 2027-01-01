// Package webhooksign provides the HMAC-SHA256 signature format used for
// outbound Janus webhooks: "sha256=<hex digest>" over the exact request body.
package webhooksign

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// Sign returns the GitHub-style SHA-256 HMAC signature of body keyed by secret.
// Empty secrets produce an empty signature (no signature header is sent).
func Sign(secret string, body []byte) string {
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
