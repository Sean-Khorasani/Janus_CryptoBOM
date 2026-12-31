package httpapi

import (
	"github.com/janus-cbom/janus/server/internal/netguard"
)

// validateWebhookURL applies SSRF protections to operator-supplied webhook
// destinations (HTTP-02) using the shared netguard policy. Runtime dispatch
// additionally uses netguard.NewSafeClient to validate resolved IPs and
// redirects.
func validateWebhookURL(rawURL string) error {
	return netguard.ValidateURL(rawURL)
}
