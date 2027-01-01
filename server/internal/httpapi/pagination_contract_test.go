package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type paginationMockStore struct {
	*handlerMockStore
	compParams    store.QueryParams
	findingParams store.QueryParams
	compResult    []store.Component
	findingResult []store.Finding
	assetParams   store.FleetQueryParams
	assetResult   []store.Asset
	assetTotal    int64
}

func (m *paginationMockStore) AssetsPaginated(_ context.Context, params store.FleetQueryParams) ([]store.Asset, int64, error) {
	m.assetParams = params
	return m.assetResult, m.assetTotal, nil
}

func (m *paginationMockStore) ComponentsPaginated(_ context.Context, params store.QueryParams) ([]store.Component, int64, error) {
	m.compParams = params
	if m.compResult == nil {
		return []store.Component{}, 42, nil
	}
	return m.compResult, 42, nil
}

func (m *paginationMockStore) FindingsPaginated(_ context.Context, params store.QueryParams) ([]store.Finding, int64, error) {
	m.findingParams = params
	if m.findingResult == nil {
		return []store.Finding{}, 77, nil
	}
	return m.findingResult, 77, nil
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
		"/api/findings?limit=25&offset=25&sort=algorithm&order=desc&status=open&severity_gte=4&severity_lte=5&min_confidence=0.7&sla_breached=true&include_baselined=true",
		"", "viewer", "viewer", "tenant-a")
	api.findings(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "77" {
		t.Fatalf("findings filters: status=%d total=%q", w.Code, w.Header().Get("X-Total-Count"))
	}
	fp := st.findingParams
	if fp.Limit != 25 || fp.Offset != 25 || fp.Sort != "algorithm" || fp.Order != "desc" ||
		fp.Status != "open" || fp.SeverityGte != 4 || fp.SeverityLte != 5 ||
		fp.MinConfidence != 0.7 || !fp.IncludeBaselined || !fp.SlaBreached || fp.TenantID != "tenant-a" {
		t.Fatalf("findings filter params: %+v", fp)
	}

	for _, bad := range []string{"min_confidence=abc", "min_confidence=1.5", "sla_breached=maybe", "include_baselined=maybe"} {
		w = httptest.NewRecorder()
		req = iamCtxRequest(http.MethodGet, "/api/findings?"+bad, "", "viewer", "viewer", "tenant-a")
		api.findings(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid query %q: status=%d body=%s", bad, w.Code, w.Body.String())
		}
	}
}

func TestFindingsAndComponentsCursorPaginationContract(t *testing.T) {
	scanTime := time.Date(2027, 2, 3, 4, 5, 6, 123456000, time.UTC)
	st := &paginationMockStore{
		handlerMockStore: &handlerMockStore{},
		compResult: []store.Component{
			{HostUUID: "host-1", TelemetryID: "scan-1", BomRef: "pkg:a@1", ScanFinished: scanTime},
			{HostUUID: "host-2", TelemetryID: "scan-2", BomRef: "pkg:b@1", ScanFinished: scanTime.Add(-time.Minute)},
		},
		findingResult: []store.Finding{
			{FindingID: "finding-1", Severity: 5, Status: "open"},
			{FindingID: "finding-2", Severity: 4, Status: "open"},
		},
	}
	api := &API{store: st}

	// Components cursor.
	w := httptest.NewRecorder()
	api.components(w, iamCtxRequest(http.MethodGet, "/api/components?limit=2", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "42" {
		t.Fatalf("components page: %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	next := w.Header().Get("X-Next-Cursor")
	if next == "" {
		t.Fatal("missing component X-Next-Cursor")
	}
	compCursor, err := decodeComponentCursor(next)
	if err != nil || compCursor.HostUUID != "host-2" || compCursor.BomRef != "pkg:b@1" ||
		compCursor.ScanID != "scan-2" || !compCursor.ScanFinished.Equal(st.compResult[1].ScanFinished) {
		t.Fatalf("decoded component cursor = %+v err=%v", compCursor, err)
	}
	w = httptest.NewRecorder()
	api.components(w, iamCtxRequest(http.MethodGet, "/api/components?limit=2&sort=scan_finished&order=desc&cursor="+next, "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || st.compParams.CursorComponent == nil ||
		st.compParams.CursorComponent.HostUUID != "host-2" || st.compParams.Offset != 0 {
		t.Fatalf("components cursor request = %d params=%+v", w.Code, st.compParams)
	}
	for _, bad := range []string{
		"limit=2&sort=name&cursor=" + next,
		"limit=2&order=asc&cursor=" + next,
		"limit=2&offset=1&cursor=" + next,
		"limit=2&cursor=not-base64!",
		"limit=2&cursor=bm90LWEtY3Vyc29y",
	} {
		w = httptest.NewRecorder()
		api.components(w, iamCtxRequest(http.MethodGet, "/api/components?"+bad, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid component cursor %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Findings cursor.
	w = httptest.NewRecorder()
	api.findings(w, iamCtxRequest(http.MethodGet, "/api/findings?limit=2", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "77" {
		t.Fatalf("findings page: %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	next = w.Header().Get("X-Next-Cursor")
	if next == "" {
		t.Fatal("missing finding X-Next-Cursor")
	}
	findingCursor, err := decodeFindingCursor(next)
	if err != nil || findingCursor.Severity != 4 || findingCursor.FindingID != "finding-2" {
		t.Fatalf("decoded finding cursor = %+v err=%v", findingCursor, err)
	}
	w = httptest.NewRecorder()
	api.findings(w, iamCtxRequest(http.MethodGet, "/api/findings?limit=2&sort=severity&order=desc&cursor="+next, "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || st.findingParams.CursorFinding == nil ||
		st.findingParams.CursorFinding.FindingID != "finding-2" || st.findingParams.Offset != 0 {
		t.Fatalf("findings cursor request = %d params=%+v", w.Code, st.findingParams)
	}
	for _, bad := range []string{
		"limit=2&sort=hostname&cursor=" + next,
		"limit=2&order=asc&cursor=" + next,
		"limit=2&offset=1&cursor=" + next,
		"limit=2&cursor=not-base64!",
		"limit=2&cursor=bm90LWEtY3Vyc29y",
	} {
		w = httptest.NewRecorder()
		api.findings(w, iamCtxRequest(http.MethodGet, "/api/findings?"+bad, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid finding cursor %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
}

func TestAssetsCursorPaginationContract(t *testing.T) {
	now := time.Date(2027, 1, 2, 3, 4, 5, 123456000, time.UTC)
	st := &paginationMockStore{
		handlerMockStore: &handlerMockStore{},
		assetTotal:       3,
		assetResult: []store.Asset{
			{HostUUID: "host-1", LastSeen: now},
			{HostUUID: "host-2", LastSeen: now.Add(-time.Minute)},
		},
	}
	api := &API{store: st}

	w := httptest.NewRecorder()
	api.assets(w, iamCtxRequest(http.MethodGet, "/api/assets?limit=2", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "3" {
		t.Fatalf("assets page: status=%d total=%q body=%s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	next := w.Header().Get("X-Next-Cursor")
	if next == "" {
		t.Fatal("missing X-Next-Cursor on full cursor-compatible page")
	}
	if st.assetParams.Limit != 2 || st.assetParams.Offset != 0 || st.assetParams.CursorLastSeen != nil || st.assetParams.TenantID != "tenant-a" {
		t.Fatalf("initial asset params: %+v", st.assetParams)
	}
	decodedTime, decodedHost, err := decodeAssetCursor(next)
	if err != nil || decodedHost != "host-2" || !decodedTime.Equal(st.assetResult[1].LastSeen) {
		t.Fatalf("decoded cursor = %v %q err=%v", decodedTime, decodedHost, err)
	}

	// Following the cursor passes the keyset boundary to the store.
	w = httptest.NewRecorder()
	api.assets(w, iamCtxRequest(http.MethodGet, "/api/assets?limit=2&cursor="+next, "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("cursor page: %d %s", w.Code, w.Body.String())
	}
	if st.assetParams.CursorLastSeen == nil || !st.assetParams.CursorLastSeen.Equal(st.assetResult[1].LastSeen) ||
		st.assetParams.CursorHostUUID != "host-2" || st.assetParams.Offset != 0 {
		t.Fatalf("cursor asset params: %+v", st.assetParams)
	}

	// Explicit equivalent ordering is allowed; incompatible ordering/offset/cursor rejected.
	w = httptest.NewRecorder()
	api.assets(w, iamCtxRequest(http.MethodGet, "/api/assets?limit=2&sort=last_seen&order=desc&cursor="+next, "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("explicit cursor ordering: %d %s", w.Code, w.Body.String())
	}
	for _, bad := range []string{
		"limit=2&cursor=" + next + "&sort=hostname",
		"limit=2&cursor=" + next + "&order=asc",
		"limit=2&offset=1&cursor=" + next,
		"limit=2&cursor=not-base64!",
		"limit=2&cursor=bm90LWEtY3Vyc29y",
	} {
		w = httptest.NewRecorder()
		api.assets(w, iamCtxRequest(http.MethodGet, "/api/assets?"+bad, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid cursor query %q: %d %s", bad, w.Code, w.Body.String())
		}
	}
}
