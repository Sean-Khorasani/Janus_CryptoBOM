package notify

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	// CertificateExpiryWindowDays is the look-ahead window used for expiry
	// alerts; it matches the expiring_90_days health bucket.
	CertificateExpiryWindowDays = 90
	// DefaultCertificateExpiryInterval is how often the background worker
	// evaluates certificates for expiry alerts.
	DefaultCertificateExpiryInterval = 12 * time.Hour
)

// CertificateExpiryStore is the subset of store.Store used by expiry alerting.
type CertificateExpiryStore interface {
	RouteStore
	ListExpiringCertificates(ctx context.Context, withinDays int) ([]store.TenantCertificate, error)
}

// CertificateExpiryAlert turns a certificate into a human-facing alert when it
// is expired or expires within the 30/90-day buckets. Severity is 5 (expired),
// 4 (within 30 days) or 3 (within 90 days). The finding id is stable per
// certificate and bucket so route dedup suppresses repeated alerts.
func CertificateExpiryAlert(cert store.TLSCertificate, now time.Time) (Alert, bool) {
	if cert.NotAfter == nil {
		return Alert{}, false
	}
	state, days := store.ComputeCertificateExpiry(cert.NotAfter, now)
	if state == "unknown" || state == "valid" {
		return Alert{}, false
	}
	host := cert.Hostname
	if host == "" {
		host = cert.HostUUID
	}
	target := cert.Target
	if target == "" {
		target = cert.CertID
	}
	subject := cert.Subject
	if subject == "" {
		subject = target
	}
	when := cert.NotAfter.UTC().Format(time.RFC3339)
	severity := 3
	switch state {
	case "expired":
		severity = 5
	case "expiring_30d":
		severity = 4
	}
	var title, description string
	if state == "expired" {
		title = "TLS certificate expired"
		description = fmt.Sprintf("TLS certificate %s for %s on %s expired on %s", subject, target, host, when)
	} else {
		d := 0
		if days != nil {
			d = *days
		}
		title = fmt.Sprintf("TLS certificate expiring in %d days", d)
		description = fmt.Sprintf("TLS certificate %s for %s on %s expires on %s", subject, target, host, when)
	}
	return Alert{
		Title:       title,
		Severity:    severity,
		Hostname:    cert.Hostname,
		HostUUID:    cert.HostUUID,
		Algorithm:   "X.509",
		FindingID:   fmt.Sprintf("cert-expiry:%s:%s", cert.CertID, state),
		Description: description,
		PolicyRule:  "CERT-EXPIRY",
	}, true
}

// DispatchCertificateExpiry evaluates all certificates expiring within
// CertificateExpiryWindowDays and dispatches alerts through each owning
// tenant's enabled notification routes. It returns the number of certificates
// evaluated and the number of alerts dispatched.
func DispatchCertificateExpiry(ctx context.Context, st CertificateExpiryStore, now time.Time, client *http.Client, smtpSend SMTPSendFunc) (int, int) {
	certs, err := st.ListExpiringCertificates(ctx, CertificateExpiryWindowDays)
	if err != nil {
		slog.Warn("certificate expiry lookup failed", "error", err)
		return 0, 0
	}
	evaluated, dispatched := 0, 0
	for _, tc := range certs {
		evaluated++
		alert, ok := CertificateExpiryAlert(tc.Certificate, now)
		if !ok {
			continue
		}
		Dispatch(ctx, st, tc.TenantID, alert, client, smtpSend)
		dispatched++
	}
	return evaluated, dispatched
}

// RunCertificateExpiryWorker scans for expiring certificates on an interval
// until ctx is cancelled.
func RunCertificateExpiryWorker(ctx context.Context, st CertificateExpiryStore, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultCertificateExpiryInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			scanCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			evaluated, dispatched := DispatchCertificateExpiry(scanCtx, st, time.Now(), nil, nil)
			cancel()
			if evaluated > 0 {
				slog.Info("certificate expiry scan completed", "evaluated", evaluated, "alerts", dispatched)
			}
		}
	}
}
