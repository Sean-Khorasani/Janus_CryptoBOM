package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type certNotifyStore struct {
	*memRouteStore
	certs   []store.TenantCertificate
	gotDays int
}

func (m *certNotifyStore) ListExpiringCertificates(_ context.Context, withinDays int) ([]store.TenantCertificate, error) {
	m.gotDays = withinDays
	return m.certs, nil
}

func tPtr(t time.Time) *time.Time { return &t }

func TestCertificateExpiryAlertBuckets(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		notAfter *time.Time
		ok       bool
		severity int
		title    string
		finding  string
	}{
		{"unknown", nil, false, 0, "", ""},
		{"valid", tPtr(now.Add(120 * 24 * time.Hour)), false, 0, "", ""},
		{"ninety", tPtr(now.Add(60 * 24 * time.Hour)), true, 3, "TLS certificate expiring in 60 days", "cert-expiry:c1:expiring_90d"},
		{"thirty", tPtr(now.Add(10 * 24 * time.Hour)), true, 4, "TLS certificate expiring in 10 days", "cert-expiry:c1:expiring_30d"},
		{"expired", tPtr(now.Add(-3 * 24 * time.Hour)), true, 5, "TLS certificate expired", "cert-expiry:c1:expired"},
	}
	for _, tc := range cases {
		cert := store.TLSCertificate{
			CertID: "c1", HostUUID: "host-1", Hostname: "web-1", Target: "web-1:443",
			Subject: "CN=web-1", Issuer: "Example CA", NotAfter: tc.notAfter,
		}
		alert, ok := CertificateExpiryAlert(cert, now)
		if ok != tc.ok {
			t.Fatalf("%s: ok=%v want %v (alert=%+v)", tc.name, ok, tc.ok, alert)
		}
		if !ok {
			continue
		}
		if alert.Severity != tc.severity || alert.Title != tc.title || alert.FindingID != tc.finding ||
			alert.Algorithm != "X.509" || alert.PolicyRule != "CERT-EXPIRY" || alert.Hostname != "web-1" ||
			alert.HostUUID != "host-1" {
			t.Fatalf("%s: alert = %+v", tc.name, alert)
		}
		if !strings.Contains(alert.Description, "CN=web-1") || !strings.Contains(alert.Description, "web-1:443") {
			t.Fatalf("%s: description = %q", tc.name, alert.Description)
		}
	}
	// Missing subject/target/hostname fall back to ids in text fields.
	cert := store.TLSCertificate{CertID: "c2", HostUUID: "host-2", NotAfter: tPtr(now.Add(-time.Hour))}
	alert, ok := CertificateExpiryAlert(cert, now)
	if !ok || alert.Hostname != "" || !strings.Contains(alert.Description, "c2") || !strings.Contains(alert.Description, "host-2") {
		t.Fatalf("fallback alert = %+v ok=%v", alert, ok)
	}
}

func TestDispatchCertificateExpiryAlertsPerTenantWithDedup(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		mu.Lock()
		bodies = append(bodies, string(buf[:n]))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st := &certNotifyStore{memRouteStore: newMemRouteStore()}
	st.routes["route-a"] = store.NotificationRoute{
		RouteID: "route-a", TenantID: "tenant-a", Name: "slack-a", Channel: "slack",
		Target: srv.URL, MinSeverity: 1, DedupMinutes: 60, Enabled: true,
	}
	st.routes["route-b-admin"] = store.NotificationRoute{
		RouteID: "route-b-admin", TenantID: "tenant-b", Name: "slack-b", Channel: "slack",
		Target: srv.URL, MinSeverity: 5, DedupMinutes: 60, Enabled: true,
	}
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	st.certs = []store.TenantCertificate{
		{TenantID: "tenant-a", Certificate: store.TLSCertificate{CertID: "a-expired", HostUUID: "host-a", Hostname: "a1", Target: "a1:443", Subject: "CN=a-expired", NotAfter: tPtr(now.Add(-48 * time.Hour))}},
		{TenantID: "tenant-a", Certificate: store.TLSCertificate{CertID: "a-30", HostUUID: "host-a", Hostname: "a1", Target: "a1:8443", Subject: "CN=a-30", NotAfter: tPtr(now.Add(10 * 24 * time.Hour))}},
		{TenantID: "tenant-a", Certificate: store.TLSCertificate{CertID: "a-90", HostUUID: "host-a", Hostname: "a1", Target: "a1:9443", Subject: "CN=a-90", NotAfter: tPtr(now.Add(60 * 24 * time.Hour))}},
		{TenantID: "tenant-a", Certificate: store.TLSCertificate{CertID: "a-valid", HostUUID: "host-a", Hostname: "a1", Target: "a1:10443", Subject: "CN=a-valid", NotAfter: tPtr(now.Add(200 * 24 * time.Hour))}},
		{TenantID: "tenant-b", Certificate: store.TLSCertificate{CertID: "b-30", HostUUID: "host-b", Hostname: "b1", Target: "b1:443", Subject: "CN=b-30", NotAfter: tPtr(now.Add(5 * 24 * time.Hour))}},
	}

	evaluated, dispatched := DispatchCertificateExpiry(context.Background(), st, now, srv.Client(), nil)
	if st.gotDays != CertificateExpiryWindowDays {
		t.Fatalf("withinDays = %d, want %d", st.gotDays, CertificateExpiryWindowDays)
	}
	if evaluated != 5 || dispatched != 4 {
		t.Fatalf("evaluated=%d dispatched=%d, want 5/4", evaluated, dispatched)
	}
	// tenant-a route receives expired + 30d + 90d; tenant-b's MinSeverity 5 route
	// skips its 30d certificate; tenant-a must never receive tenant-b's alert.
	mu.Lock()
	initialBodies := append([]string(nil), bodies...)
	mu.Unlock()
	if len(initialBodies) != 3 {
		t.Fatalf("delivered %d alerts, want 3: %v", len(initialBodies), initialBodies)
	}
	joined := strings.Join(initialBodies, "\n")
	for _, want := range []string{"TLS certificate expired", "TLS certificate expiring in 10 days", "TLS certificate expiring in 60 days"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing delivered alert %q in %s", want, joined)
		}
	}
	if strings.Contains(joined, "CN=b-30") || strings.Contains(joined, "a-valid") {
		t.Fatalf("unexpected alert delivered: %s", joined)
	}
	deliveries := 0
	for _, d := range st.deliveries {
		if d.TenantID == "tenant-a" && (d.FindingID == "cert-expiry:b-30:expiring_30d" || strings.Contains(d.FindingID, "b-30")) {
			t.Fatalf("tenant-b delivery leaked into tenant-a: %+v", d)
		}
		deliveries++
	}
	if deliveries != 3 {
		t.Fatalf("delivery rows = %d, want 3", deliveries)
	}

	// A second scan within the dedup window must not re-deliver.
	evaluated, dispatched = DispatchCertificateExpiry(context.Background(), st, now, srv.Client(), nil)
	if evaluated != 5 || dispatched != 4 {
		t.Fatalf("second scan evaluated=%d dispatched=%d", evaluated, dispatched)
	}
	mu.Lock()
	afterSecond := len(bodies)
	mu.Unlock()
	if afterSecond != 3 {
		t.Fatalf("dedup failed: delivered %d alerts total, want 3", afterSecond)
	}
}
