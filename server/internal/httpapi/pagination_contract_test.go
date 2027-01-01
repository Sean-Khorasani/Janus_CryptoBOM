package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

type paginationMockStore struct {
	*handlerMockStore
	compParams    store.QueryParams
	findingParams store.QueryParams
}

func (m *paginationMockStore) ComponentsPaginated(_ context.Context, params store.QueryParams) ([]store.Component, int64, error) {
	m.compParams = params
	return []store.Component{}, 42, nil
}

func (m *paginationMockStore) FindingsPaginated(_ context.Context, params store.QueryParams) ([]store.Finding, int64, error) {
	m.findingParams = params
	return []store.Finding{}, 77, nil
}

func TestComponentsAndFindingsAlwaysReturnTotalAndClampLimits(t *testing.T) {
	st := &paginationMockStore{handlerMockStore: &handlerMockStore{}}
	api := &API{store: st}

	w := httptest.NewRecorder()
	req := iamCtxRequest(http.MethodGet, "/api/components", "", "viewer", "viewer", "tenant-a")
	api.components(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "42" {
		t.Fatalf("components defaults: status=%d total=%q", w.Code, w.Header().Get("X-Total-Count"))
	}
	if st.compParams.Limit != 500 || st.compParams.TenantID != "tenant-a" {
		t.Fatalf("components default params: %+v", st.compParams)
	}

	w = httptest.NewRecorder()
	req = iamCtxRequest(http.MethodGet, "/api/components?limit=9999&offset=10&sort=name&order=asc&search=crypto", "", "viewer", "viewer", "tenant-a")
	api.components(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "42" {
		t.Fatalf("components query: status=%d total=%q", w.Code, w.Header().Get("X-Total-Count"))
	}
	if st.compParams.Limit != 500 || st.compParams.Offset != 10 || st.compParams.Sort != "name" || st.compParams.Order != "asc" || st.compParams.Search != "crypto" {
		t.Fatalf("components query params: %+v", st.compParams)
	}

	w = httptest.NewRecorder()
	req = iamCtxRequest(http.MethodGet, "/api/findings", "", "viewer", "viewer", "tenant-a")
	api.findings(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "77" {
		t.Fatalf("findings defaults: status=%d total=%q", w.Code, w.Header().Get("X-Total-Count"))
	}
	if st.findingParams.Limit != 200 || st.findingParams.TenantID != "tenant-a" {
		t.Fatalf("findings default params: %+v", st.findingParams)
	}

	w = httptest.NewRecorder()
	req = iamCtxRequest(http.MethodGet, "/api/findings?limit=9999&offset=5&sort=hostname&order=ASC&search=rsa", "", "viewer", "viewer", "tenant-a")
	api.findings(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "77" {
		t.Fatalf("findings query: status=%d total=%q", w.Code, w.Header().Get("X-Total-Count"))
	}
	if st.findingParams.Limit != 500 || st.findingParams.Offset != 5 || st.findingParams.Sort != "hostname" || st.findingParams.Order != "ASC" || st.findingParams.Search != "rsa" {
		t.Fatalf("findings query params: %+v", st.findingParams)
	}

	w = httptest.NewRecorder()
	req = iamCtxRequest(http.MethodGet,
		"/api/findings?limit=25&offset=25&sort=algorithm&order=desc&status=open&severity_gte=4&severity_lte=5&min_confidence=0.7&sla_breached=true",
		"", "viewer", "viewer", "tenant-a")
	api.findings(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "77" {
		t.Fatalf("findings filters: status=%d total=%q", w.Code, w.Header().Get("X-Total-Count"))
	}
	fp := st.findingParams
	if fp.Limit != 25 || fp.Offset != 25 || fp.Sort != "algorithm" || fp.Order != "desc" ||
		fp.Status != "open" || fp.SeverityGte != 4 || fp.SeverityLte != 5 ||
		fp.MinConfidence != 0.7 || !fp.SlaBreached || fp.TenantID != "tenant-a" {
		t.Fatalf("findings filter params: %+v", fp)
	}

	for _, bad := range []string{"min_confidence=abc", "min_confidence=1.5", "sla_breached=maybe"} {
		w = httptest.NewRecorder()
		req = iamCtxRequest(http.MethodGet, "/api/findings?"+bad, "", "viewer", "viewer", "tenant-a")
		api.findings(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid query %q: status=%d body=%s", bad, w.Code, w.Body.String())
		}
	}
}
