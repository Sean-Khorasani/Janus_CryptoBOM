package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type certInventoryMockStore struct {
	*handlerMockStore
	gotTenant string
	certs     []store.TLSCertificate
	err       error
}

func (m *certInventoryMockStore) ListCertificatesForTenant(_ context.Context, tenantID string) ([]store.TLSCertificate, error) {
	m.gotTenant = tenantID
	if m.err != nil {
		return nil, m.err
	}
	return append([]store.TLSCertificate(nil), m.certs...), nil
}

func certInventoryFixture() []store.TLSCertificate {
	now := time.Now().UTC()
	t := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	return []store.TLSCertificate{
		{CertID: "cert-expired", HostUUID: "host-a1", Hostname: "web-a1", Target: "web-a1:443", ProtocolVersion: "TLS1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", Subject: "CN=expired.example", Issuer: "Old CA", NotAfter: t(-10 * 24 * time.Hour), LastSeenAt: now, ScanID: "scan-1"},
		{CertID: "cert-30", HostUUID: "host-a1", Hostname: "web-a1", Target: "web-a1:8443", Subject: "CN=thirty.example", Issuer: "Example CA", NotAfter: t(10 * 24 * time.Hour), LastSeenAt: now},
		{CertID: "cert-90", HostUUID: "host-a2", Hostname: "api-a2", Target: "api-a2:443", Subject: "CN=ninety.example", Issuer: "Example CA", NotAfter: t(60 * 24 * time.Hour), LastSeenAt: now},
		{CertID: "cert-valid", HostUUID: "host-a2", Hostname: "api-a2", Target: "api-a2:8443", Subject: "CN=valid.example", Issuer: "Example CA", NotAfter: t(120 * 24 * time.Hour), LastSeenAt: now},
		{CertID: "cert-unknown", HostUUID: "host-a3", Hostname: "legacy-a3", Target: "legacy-a3:443", Subject: "CN=unknown.example", Issuer: "Example CA", NotAfter: nil, LastSeenAt: now},
	}
}

func TestCertificateInventoryStatesFiltersAndPagination(t *testing.T) {
	st := &certInventoryMockStore{
		handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}},
		certs:            certInventoryFixture(),
	}
	api := &API{store: st, revoked: newRevocationCache()}

	rec := httptest.NewRecorder()
	api.certificates(rec, iamCtxRequest(http.MethodGet, "/api/certificates", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("list certificates: %d %s", rec.Code, rec.Body.String())
	}
	if st.gotTenant != "tenant-a" {
		t.Fatalf("store tenant = %q, want tenant-a", st.gotTenant)
	}
	if got := rec.Header().Get("X-Total-Count"); got != "5" {
		t.Fatalf("X-Total-Count = %q, want 5", got)
	}
	var all []store.TLSCertificate
	if err := json.Unmarshal(rec.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	wantStates := []string{"expired", "expiring_30d", "expiring_90d", "valid", "unknown"}
	if len(all) != len(wantStates) {
		t.Fatalf("got %d certs: %s", len(all), rec.Body.String())
	}
	for i, want := range wantStates {
		if all[i].State != want {
			t.Fatalf("cert[%d] state = %q, want %q", i, all[i].State, want)
		}
		if want == "unknown" {
			if all[i].DaysUntilExpiry != nil {
				t.Fatalf("unknown cert days = %v, want nil", *all[i].DaysUntilExpiry)
			}
		} else if all[i].DaysUntilExpiry == nil {
			t.Fatalf("cert[%d] missing days_until_expiry", i)
		}
	}
	if all[0].Subject != "CN=expired.example" || all[0].Issuer != "Old CA" || all[0].Hostname != "web-a1" ||
		all[0].ProtocolVersion != "TLS1.3" || all[0].CipherSuite != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("first cert details = %+v", all[0])
	}
	if all[3].DaysUntilExpiry == nil || *all[3].DaysUntilExpiry < 119 || *all[3].DaysUntilExpiry > 121 {
		t.Fatalf("valid cert days = %v, want ~120", all[3].DaysUntilExpiry)
	}

	// State filters (case-insensitive) map to one cert each.
	for state, id := range map[string]string{
		"expired":      "cert-expired",
		"expiring_30d": "cert-30",
		"expiring_90d": "cert-90",
		"valid":        "cert-valid",
		"unknown":      "cert-unknown",
		"EXPIRED":      "cert-expired",
	} {
		rec = httptest.NewRecorder()
		api.certificates(rec, iamCtxRequest(http.MethodGet, "/api/certificates?state="+state, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
			t.Fatalf("state=%s: %d total=%q body=%s", state, rec.Code, rec.Header().Get("X-Total-Count"), rec.Body.String())
		}
		var one []store.TLSCertificate
		if err := json.Unmarshal(rec.Body.Bytes(), &one); err != nil {
			t.Fatal(err)
		}
		if len(one) != 1 || one[0].CertID != id {
			t.Fatalf("state=%s got %+v, want %s", state, one, id)
		}
	}

	// Host, text and combined filters.
	for _, tc := range []struct {
		query string
		ids   []string
	}{
		{"host_uuid=host-a2", []string{"cert-90", "cert-valid"}},
		{"q=THIRTY", []string{"cert-30"}},
		{"q=old+ca", []string{"cert-expired"}},
		{"q=tls_aes_256", []string{"cert-expired"}},
		{"q=legacy-a3", []string{"cert-unknown"}},
		{"q=example+ca&state=valid", []string{"cert-valid"}},
		{"host_uuid=host-a2&q=8443", []string{"cert-valid"}},
		{"q=missing", []string{}},
	} {
		rec = httptest.NewRecorder()
		api.certificates(rec, iamCtxRequest(http.MethodGet, "/api/certificates?"+tc.query, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("query %q: %d %s", tc.query, rec.Code, rec.Body.String())
		}
		var got []store.TLSCertificate
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got) != len(tc.ids) {
			t.Fatalf("query %q got %d certs %+v, want %v", tc.query, len(got), got, tc.ids)
		}
		for i, id := range tc.ids {
			if got[i].CertID != id {
				t.Fatalf("query %q cert[%d] = %s, want %s", tc.query, i, got[i].CertID, id)
			}
		}
		if rec.Header().Get("X-Total-Count") != intStr(int64(len(tc.ids))) {
			t.Fatalf("query %q total header = %q, want %d", tc.query, rec.Header().Get("X-Total-Count"), len(tc.ids))
		}
	}

	// Pagination keeps the filtered total in X-Total-Count.
	rec = httptest.NewRecorder()
	api.certificates(rec, iamCtxRequest(http.MethodGet, "/api/certificates?limit=2&offset=1", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "5" {
		t.Fatalf("page: %d total=%q", rec.Code, rec.Header().Get("X-Total-Count"))
	}
	var page []store.TLSCertificate
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page) != 2 || page[0].CertID != "cert-30" || page[1].CertID != "cert-90" {
		t.Fatalf("page = %+v", page)
	}
	rec = httptest.NewRecorder()
	api.certificates(rec, iamCtxRequest(http.MethodGet, "/api/certificates?offset=99", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" || rec.Header().Get("X-Total-Count") != "5" {
		t.Fatalf("offset beyond end: %d total=%q body=%s", rec.Code, rec.Header().Get("X-Total-Count"), rec.Body.String())
	}

	// Validation and method gate.
	for _, path := range []string{
		"/api/certificates?state=bogus",
		"/api/certificates?limit=0",
		"/api/certificates?limit=501",
		"/api/certificates?limit=abc",
		"/api/certificates?offset=-1",
		"/api/certificates?offset=nope",
	} {
		rec = httptest.NewRecorder()
		api.certificates(rec, iamCtxRequest(http.MethodGet, path, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid %q: got %d, want 400 (%s)", path, rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	api.certificates(rec, iamCtxRequest(http.MethodPost, "/api/certificates", "{}", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST certificates: got %d, want 405", rec.Code)
	}
	st.err = errDBDown
	rec = httptest.NewRecorder()
	api.certificates(rec, iamCtxRequest(http.MethodGet, "/api/certificates", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code == http.StatusOK {
		t.Fatalf("store error should fail inventory: %d", rec.Code)
	}
}
