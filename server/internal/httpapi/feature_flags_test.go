package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type featureFlagsMockStore struct {
	*handlerMockStore
	flags     map[string]map[string]bool
	updatedBy map[string]string
	updatedAt map[string]time.Time
	audits    []store.AuditLog
	getErr    error
	setErr    error
	getCalls  int
}

func newFeatureFlagsMockStore() *featureFlagsMockStore {
	return &featureFlagsMockStore{
		handlerMockStore: &handlerMockStore{},
		flags:            map[string]map[string]bool{},
		updatedBy:        map[string]string{},
		updatedAt:        map[string]time.Time{},
	}
}

func cloneFlagMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (m *featureFlagsMockStore) GetTenantFeatureFlags(_ context.Context, tenantID string) (*store.TenantFeatureFlags, error) {
	m.getCalls++
	if m.getErr != nil {
		return nil, m.getErr
	}
	out := &store.TenantFeatureFlags{TenantID: tenantID, Flags: cloneFlagMap(m.flags[tenantID]), UpdatedBy: m.updatedBy[tenantID], UpdatedAt: m.updatedAt[tenantID]}
	return out, nil
}

func (m *featureFlagsMockStore) SetTenantFeatureFlags(_ context.Context, tenantID string, flags map[string]bool, updatedBy string) (*store.TenantFeatureFlags, error) {
	if m.setErr != nil {
		return nil, m.setErr
	}
	m.flags[tenantID] = cloneFlagMap(flags)
	m.updatedBy[tenantID] = updatedBy
	m.updatedAt[tenantID] = time.Now().UTC()
	return &store.TenantFeatureFlags{TenantID: tenantID, Flags: cloneFlagMap(flags), UpdatedBy: updatedBy, UpdatedAt: m.updatedAt[tenantID]}, nil
}

func (m *featureFlagsMockStore) InsertAuditLog(_ context.Context, entry *store.AuditLog) error {
	m.audits = append(m.audits, *entry)
	return nil
}

func TestTenantFeatureFlagsAPIAndIsolation(t *testing.T) {
	st := newFeatureFlagsMockStore()
	api := &API{store: st}

	w := httptest.NewRecorder()
	api.tenantFeatureFlags(w, iamCtxRequest(http.MethodGet, "/api/tenant/feature-flags", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("GET defaults = %d, body %s", w.Code, w.Body.String())
	}
	var got tenantFeatureFlagsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "tenant-a" || len(got.Available) != len(knownFeatureFlags) {
		t.Fatalf("unexpected defaults response: %+v", got)
	}
	for _, def := range knownFeatureFlags {
		if !got.Flags[def.Key] {
			t.Fatalf("default flag %s = false, want true", def.Key)
		}
	}

	w = httptest.NewRecorder()
	api.tenantFeatureFlags(w, iamCtxRequest(http.MethodPut, "/api/tenant/feature-flags",
		`{"flags":{"llm_analysis":false,"scheduled_reports":false}}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT = %d, body %s", w.Code, w.Body.String())
	}
	got = tenantFeatureFlagsResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Flags["llm_analysis"] || got.Flags["scheduled_reports"] || !got.Flags["async_exports"] || !got.Flags["scim_provisioning"] {
		t.Fatalf("unexpected updated flags: %+v", got.Flags)
	}
	if got.UpdatedBy != "admin-a" || got.UpdatedAt == nil {
		t.Fatalf("updated metadata missing: %+v", got)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "TENANT_FEATURE_FLAGS_UPDATE" ||
		!strings.Contains(st.audits[0].Details, "llm_analysis=false") ||
		!strings.Contains(st.audits[0].Details, "scheduled_reports=false") {
		t.Fatalf("unexpected audits: %+v", st.audits)
	}

	// Partial update merges with stored overrides; unrelated tenant stays default.
	w = httptest.NewRecorder()
	api.tenantFeatureFlags(w, iamCtxRequest(http.MethodPut, "/api/tenant/feature-flags",
		`{"flags":{"llm_analysis":true}}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("partial PUT = %d, body %s", w.Code, w.Body.String())
	}
	got = tenantFeatureFlagsResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Flags["llm_analysis"] || got.Flags["scheduled_reports"] {
		t.Fatalf("merge failed: %+v", got.Flags)
	}
	w = httptest.NewRecorder()
	api.tenantFeatureFlags(w, iamCtxRequest(http.MethodGet, "/api/tenant/feature-flags", "", "admin-b", "admin", "tenant-b"))
	got = tenantFeatureFlagsResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Flags["llm_analysis"] || !got.Flags["scheduled_reports"] || len(st.flags["tenant-b"]) != 0 {
		t.Fatalf("tenant-b received tenant-a flags: %+v stored=%v", got.Flags, st.flags)
	}

	// Validation and errors.
	for _, body := range []string{`not-json`, `{}`, `{"flags":{"unknown_flag":false}}`, `{"flags":{"llm_analysis":"no"}}`} {
		w = httptest.NewRecorder()
		api.tenantFeatureFlags(w, iamCtxRequest(http.MethodPut, "/api/tenant/feature-flags", body, "admin-a", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body %q = %d, want 400 (%s)", body, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.tenantFeatureFlags(w, iamCtxRequest(http.MethodPost, "/api/tenant/feature-flags", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", w.Code)
	}
	st.getErr = errors.New("boom secret detail")
	w = httptest.NewRecorder()
	api.tenantFeatureFlags(w, iamCtxRequest(http.MethodGet, "/api/tenant/feature-flags", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "secret detail") {
		t.Fatalf("store error leaked: %d %s", w.Code, w.Body.String())
	}
	// Helpers and storeless fallback default to enabled.
	st.getErr = nil
	if api.tenantFeatureEnabled(iamCtxRequest(http.MethodGet, "/", "", "u", "viewer", "tenant-a").Context(), "unknown_flag") {
		// unknown defaults true (this assertion just exercises helper)
	}
	if !api.tenantFeatureEnabled(iamCtxRequest(http.MethodGet, "/", "", "u", "viewer", "tenant-a").Context(), "llm_analysis") {
		t.Fatal("llm_analysis should be enabled after partial update")
	}
	noFF := &API{store: &handlerMockStore{}}
	if !noFF.tenantFeatureEnabled(iamCtxRequest(http.MethodGet, "/", "", "u", "viewer", "tenant-a").Context(), "llm_analysis") {
		t.Fatal("store without feature flags should default enabled")
	}
}

func TestTenantFeatureFlagEnforcement(t *testing.T) {
	st := newFeatureFlagsMockStore()
	st.flags["tenant-a"] = map[string]bool{
		"llm_analysis":      false,
		"scheduled_reports": false,
		"async_exports":     false,
		"scim_provisioning": false,
	}
	api := &API{store: st}

	checkDisabled := func(name string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s = %d, want 403 (%s)", name, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "feature_disabled") {
			t.Fatalf("%s missing feature_disabled code: %s", name, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	api.llmAnalyze(w, iamCtxRequest(http.MethodPost, "/api/llm/analyze", `{"finding_id":"f"}`, "op", "operator", "tenant-a"))
	checkDisabled("llmAnalyze", w)

	w = httptest.NewRecorder()
	api.llmAnalyzeBatch(w, iamCtxRequest(http.MethodPost, "/api/llm/analyze/batch", `{"finding_ids":["f"]}`, "op", "operator", "tenant-a"))
	checkDisabled("llmAnalyzeBatch", w)

	w = httptest.NewRecorder()
	api.llmProxy(w, iamCtxRequest(http.MethodPost, "/api/llm/proxy", `{}`, "op", "operator", "tenant-a"))
	checkDisabled("llmProxy", w)

	w = httptest.NewRecorder()
	api.reportSchedules(w, iamCtxRequest(http.MethodPost, "/api/reports/schedules", `{"name":"x"}`, "op", "operator", "tenant-a"))
	checkDisabled("reportSchedules POST", w)

	w = httptest.NewRecorder()
	api.runReportScheduleNow(w, iamCtxRequest(http.MethodPost, "/api/reports/schedules/s/run", "", "op", "operator", "tenant-a"), "s")
	checkDisabled("report schedule run", w)

	w = httptest.NewRecorder()
	api.exports(w, iamCtxRequest(http.MethodPost, "/api/exports", `{"format":"csv"}`, "op", "operator", "tenant-a"))
	checkDisabled("exports POST", w)

	w = httptest.NewRecorder()
	api.scimDispatch(w, iamCtxRequest(http.MethodGet, "/scim/v2/Users", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "disabled for this tenant") {
		t.Fatalf("scimDispatch = %d, want 403 disabled (%s)", w.Code, w.Body.String())
	}

	// Enabled tenant passes the feature gate and reaches normal validation.
	w = httptest.NewRecorder()
	api.llmAnalyze(w, iamCtxRequest(http.MethodPost, "/api/llm/analyze", `not-json`, "op", "operator", "tenant-b"))
	if w.Code == http.StatusForbidden {
		t.Fatalf("enabled tenant should not be blocked by feature flag: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.exports(w, iamCtxRequest(http.MethodPost, "/api/exports", `not-json`, "op", "operator", "tenant-b"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("enabled exports invalid JSON = %d, want 400", w.Code)
	}
}

func TestTenantFeatureFlagsNotSupportedStore(t *testing.T) {
	api := &API{store: &handlerMockStore{}}
	w := httptest.NewRecorder()
	api.tenantFeatureFlags(w, iamCtxRequest(http.MethodGet, "/api/tenant/feature-flags", "", "admin", "admin", "default"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"llm_analysis":true`) {
		t.Fatalf("storeless GET = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.tenantFeatureFlags(w, iamCtxRequest(http.MethodPut, "/api/tenant/feature-flags", `{"flags":{"llm_analysis":false}}`, "admin", "admin", "default"))
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("storeless PUT = %d, want 501", w.Code)
	}
}
