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

type searchMockStore struct {
	*handlerMockStore
	gotTenant string
	gotQuery  string
	gotLimit  int
	res       *store.SearchResults
	err       error
}

func (m *searchMockStore) SearchTenant(_ context.Context, tenantID, query string, limit int) (*store.SearchResults, error) {
	m.gotTenant = tenantID
	m.gotQuery = query
	m.gotLimit = limit
	if m.err != nil {
		return nil, m.err
	}
	return m.res, nil
}

func searchTestResults() *store.SearchResults {
	na := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	return &store.SearchResults{
		Assets: []store.SearchHit{{
			Type: "asset", ID: "host-a1", Title: "web-a1", Subtitle: "linux 6.8 10.0.0.5 alice payments",
			HostUUID: "host-a1", Hostname: "web-a1", LifecycleStatus: "active", Tags: []string{"pci", "prod"},
		}},
		Findings: []store.SearchHit{{
			Type: "finding", ID: "f-1", Title: "RSA-1024 key exchange", Subtitle: "RSA-1024 tls:web",
			HostUUID: "host-a1", Hostname: "web-a1", Severity: 4, Status: "open",
		}},
		Components: []store.SearchHit{{
			Type: "component", ID: "pkg:openssl@3.0", Title: "openssl", Subtitle: "3.0 library c",
			HostUUID: "host-a1", Hostname: "web-a1",
		}},
		Certificates: []store.SearchHit{{
			Type: "certificate", ID: "cert-1", Title: "CN=web-a1", Subtitle: "web-a1:443",
			HostUUID: "host-a1", Hostname: "web-a1", Status: "Example CA", NotAfter: &na,
		}},
		Total: 4,
	}
}

func TestSearchQueryValidationAndTenantScope(t *testing.T) {
	mock := &searchMockStore{handlerMockStore: &handlerMockStore{}, res: searchTestResults()}
	api := &API{store: mock, revoked: newRevocationCache()}

	rec := httptest.NewRecorder()
	api.search(rec, iamCtxRequest(http.MethodGet, "/api/search?q=web-a1", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("search: %d %s", rec.Code, rec.Body.String())
	}
	if mock.gotTenant != "tenant-a" || mock.gotQuery != "web-a1" || mock.gotLimit != 20 {
		t.Fatalf("store args = tenant=%q query=%q limit=%d", mock.gotTenant, mock.gotQuery, mock.gotLimit)
	}
	var res store.SearchResults
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Query != "web-a1" || res.Limit != 20 || res.Total != 4 {
		t.Fatalf("search response meta = %+v", res)
	}
	if len(res.Assets) != 1 || res.Assets[0].ID != "host-a1" || res.Assets[0].LifecycleStatus != "active" ||
		len(res.Assets[0].Tags) != 2 {
		t.Fatalf("assets = %+v", res.Assets)
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != 4 || res.Findings[0].Status != "open" {
		t.Fatalf("findings = %+v", res.Findings)
	}
	if len(res.Components) != 1 || res.Components[0].Title != "openssl" {
		t.Fatalf("components = %+v", res.Components)
	}
	if len(res.Certificates) != 1 || res.Certificates[0].NotAfter == nil || res.Certificates[0].Status != "Example CA" {
		t.Fatalf("certificates = %+v", res.Certificates)
	}
	if strings.Contains(rec.Body.String(), "tenant-a") {
		t.Fatalf("tenant id leaked in body: %s", rec.Body.String())
	}

	// Custom limit + trimmed query; tenant from context flows to store.
	rec = httptest.NewRecorder()
	api.search(rec, iamCtxRequest(http.MethodGet, "/api/search?q=++web-a1++&limit=5", "", "viewer-b", "viewer", "tenant-b"))
	if rec.Code != http.StatusOK {
		t.Fatalf("search limit: %d %s", rec.Code, rec.Body.String())
	}
	if mock.gotTenant != "tenant-b" || mock.gotQuery != "web-a1" || mock.gotLimit != 5 {
		t.Fatalf("store args = tenant=%q query=%q limit=%d", mock.gotTenant, mock.gotQuery, mock.gotLimit)
	}

	// Type filter narrows results and recomputes total.
	for _, tc := range []struct {
		typ   string
		total int
		parts map[string]int
	}{
		{"asset", 1, map[string]int{"assets": 1, "findings": 0, "components": 0, "certificates": 0}},
		{"finding,certificate", 2, map[string]int{"assets": 0, "findings": 1, "components": 0, "certificates": 1}},
		{"component,%20ASSET", 2, map[string]int{"assets": 1, "findings": 0, "components": 1, "certificates": 0}},
	} {
		rec = httptest.NewRecorder()
		api.search(rec, iamCtxRequest(http.MethodGet, "/api/search?q=web-a1&type="+tc.typ, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("type filter %q: %d %s", tc.typ, rec.Code, rec.Body.String())
		}
		var filtered map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &filtered); err != nil {
			t.Fatal(err)
		}
		if string(filtered["total"]) != intStr(int64(tc.total)) {
			t.Fatalf("type filter %q total=%s want %d", tc.typ, filtered["total"], tc.total)
		}
		for k, n := range tc.parts {
			var hits []store.SearchHit
			if err := json.Unmarshal(filtered[k], &hits); err != nil {
				t.Fatal(err)
			}
			if len(hits) != n {
				t.Fatalf("type filter %q %s=%d want %d (%s)", tc.typ, k, len(hits), n, rec.Body.String())
			}
		}
	}

	// Validation errors, method gate and store failures.
	for _, path := range []string{
		"/api/search",
		"/api/search?q=",
		"/api/search?q=+++",
		"/api/search?q=" + strings.Repeat("a", 201),
		"/api/search?q=web&limit=0",
		"/api/search?q=web&limit=51",
		"/api/search?q=web&limit=abc",
		"/api/search?q=web&type=user",
		"/api/search?q=web&type=asset,secret",
	} {
		rec = httptest.NewRecorder()
		api.search(rec, iamCtxRequest(http.MethodGet, path, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid search %q: got %d, want 400 (%s)", path, rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	api.search(rec, iamCtxRequest(http.MethodPost, "/api/search?q=web", "{}", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST search: got %d, want 405", rec.Code)
	}
	mock.err = errDBDown
	rec = httptest.NewRecorder()
	api.search(rec, iamCtxRequest(http.MethodGet, "/api/search?q=web", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code == http.StatusOK {
		t.Fatalf("store error should fail search: %d %s", rec.Code, rec.Body.String())
	}
	// A nil store result still yields empty arrays rather than nulls.
	mock.err = nil
	mock.res = nil
	rec = httptest.NewRecorder()
	api.search(rec, iamCtxRequest(http.MethodGet, "/api/search?q=web&limit=50", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil result: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "null") {
		t.Fatalf("nil search result serialized null: %s", rec.Body.String())
	}
}
