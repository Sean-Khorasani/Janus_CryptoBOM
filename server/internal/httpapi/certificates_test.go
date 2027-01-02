package httpapi

import (
	"context"
	"encoding/base64"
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

func TestCertificateInventoryKeysetCursorPagination(t *testing.T) {
	st := &certInventoryMockStore{
		handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}},
		certs:            certInventoryFixture(),
	}
	api := &API{store: st, revoked: newRevocationCache()}
	do := func(path string) (*httptest.ResponseRecorder, []store.TLSCertificate) {
		t.Helper()
		rec := httptest.NewRecorder()
		api.certificates(rec, iamCtxRequest(http.MethodGet, path, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		var page []store.TLSCertificate
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		return rec, page
	}

	rec, page := do("/api/certificates?limit=2")
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 2 || page[0].CertID != "cert-expired" || page[1].CertID != "cert-30" {
		t.Fatalf("page 1 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	cursor := rec.Header().Get("X-Next-Cursor")
	if cursor == "" {
		t.Fatal("page 1 missing X-Next-Cursor")
	}
	rec, page = do("/api/certificates?limit=2&cursor=" + cursor)
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 2 || page[0].CertID != "cert-90" || page[1].CertID != "cert-valid" {
		t.Fatalf("page 2 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	cursor = rec.Header().Get("X-Next-Cursor")
	if cursor == "" {
		t.Fatal("page 2 missing X-Next-Cursor")
	}
	rec, page = do("/api/certificates?limit=2&cursor=" + cursor)
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 1 || page[0].CertID != "cert-unknown" {
		t.Fatalf("page 3 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	if rec.Header().Get("X-Next-Cursor") != "" {
		t.Fatalf("short final page should not return cursor: %q", rec.Header().Get("X-Next-Cursor"))
	}

	// Filters apply before cursor paging and X-Total-Count remains the filtered total.
	rec, page = do("/api/certificates?host_uuid=host-a2&limit=1")
	if rec.Header().Get("X-Total-Count") != "2" || len(page) != 1 || page[0].CertID != "cert-90" {
		t.Fatalf("filtered page 1 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	rec, page = do("/api/certificates?host_uuid=host-a2&limit=1&cursor=" + rec.Header().Get("X-Next-Cursor"))
	if rec.Header().Get("X-Total-Count") != "2" || len(page) != 1 || page[0].CertID != "cert-valid" {
		t.Fatalf("filtered page 2 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}

	// Equal expiry timestamps and unknown expiry sort by cert_id; cursor walks ties without skips.
	now := time.Now().UTC().Truncate(time.Second)
	same := now.Add(24 * time.Hour)
	tieStore := &certInventoryMockStore{
		handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}},
		certs: []store.TLSCertificate{
			{CertID: "d-nil", HostUUID: "h", Target: "h:1", Subject: "CN=d", Issuer: "CA", LastSeenAt: now},
			{CertID: "c-same", HostUUID: "h", Target: "h:2", Subject: "CN=c", Issuer: "CA", NotAfter: &same, LastSeenAt: now},
			{CertID: "a-same", HostUUID: "h", Target: "h:3", Subject: "CN=a", Issuer: "CA", NotAfter: &same, LastSeenAt: now},
			{CertID: "b-nil", HostUUID: "h", Target: "h:4", Subject: "CN=b", Issuer: "CA", LastSeenAt: now},
		},
	}
	tieAPI := &API{store: tieStore, revoked: newRevocationCache()}
	walk := func(path string) (*httptest.ResponseRecorder, []store.TLSCertificate) {
		rec := httptest.NewRecorder()
		tieAPI.certificates(rec, iamCtxRequest(http.MethodGet, path, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("tie GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		var out []store.TLSCertificate
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return rec, out
	}
	gotIDs := []string{}
	next := ""
	for pageIndex := 0; pageIndex < 6; pageIndex++ {
		path := "/api/certificates?limit=1"
		if next != "" {
			path += "&cursor=" + next
		}
		rec, page := walk(path)
		if rec.Header().Get("X-Total-Count") != "4" {
			t.Fatalf("tie total = %q", rec.Header().Get("X-Total-Count"))
		}
		if len(page) == 0 {
			break
		}
		gotIDs = append(gotIDs, page[0].CertID)
		next = rec.Header().Get("X-Next-Cursor")
		if next == "" {
			break
		}
	}
	wantIDs := []string{"a-same", "c-same", "b-nil", "d-nil"}
	if strings.Join(gotIDs, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("tie cursor walk = %v, want %v", gotIDs, wantIDs)
	}

	// Invalid cursor validation.
	rec, _ = do("/api/certificates?limit=2")
	validCursor := rec.Header().Get("X-Next-Cursor")
	for _, path := range []string{
		"/api/certificates?cursor=a",
		"/api/certificates?cursor=bm90LWpzb24",
		"/api/certificates?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"v1"}`)),
		"/api/certificates?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"bad","cert_id":"cert-30"}`)),
		"/api/certificates?cursor=" + validCursor + "&offset=1",
	} {
		reqRec := httptest.NewRecorder()
		api.certificates(reqRec, iamCtxRequest(http.MethodGet, path, "", "viewer-a", "viewer", "tenant-a"))
		if reqRec.Code != http.StatusBadRequest {
			t.Fatalf("invalid %q = %d %s, want 400", path, reqRec.Code, reqRec.Body.String())
		}
	}
	reqRec := httptest.NewRecorder()
	api.certificates(reqRec, iamCtxRequest(http.MethodGet, "/api/certificates?cursor=a", "", "viewer-a", "viewer", "tenant-a"))
	if !strings.Contains(reqRec.Body.String(), "invalid cursor encoding") {
		t.Fatalf("invalid encoding body = %s", reqRec.Body.String())
	}
	api.certificates(reqRec, iamCtxRequest(http.MethodGet, "/api/certificates?cursor="+base64.RawURLEncoding.EncodeToString([]byte(`{"v":"v1"}`)), "", "viewer-a", "viewer", "tenant-a"))
	if !strings.Contains(reqRec.Body.String(), "invalid cursor payload") {
		t.Fatalf("invalid payload body = %s", reqRec.Body.String())
	}
}
