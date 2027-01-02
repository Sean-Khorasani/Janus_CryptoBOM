package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type tenantSettingsMockStore struct {
	*iamMockStore
	settings map[string]*store.TenantSettings
}

func newTenantSettingsMockStore() *tenantSettingsMockStore {
	return &tenantSettingsMockStore{iamMockStore: newIAMMockStore(), settings: map[string]*store.TenantSettings{}}
}

func (m *tenantSettingsMockStore) GetTenantSettings(_ context.Context, tenantID string) (*store.TenantSettings, error) {
	if s, ok := m.settings[tenantID]; ok {
		c := *s
		return &c, nil
	}
	return store.DefaultTenantSettings(tenantID), nil
}

func (m *tenantSettingsMockStore) UpsertTenantSettings(_ context.Context, tenantID string, s *store.TenantSettings, updatedBy string) error {
	c := *s
	c.TenantID = tenantID
	c.UpdatedBy = updatedBy
	c.UpdatedAt = time.Now()
	m.settings[tenantID] = &c
	*s = c
	return nil
}

func (m *tenantSettingsMockStore) CountAPITokensForTenant(_ context.Context, tenantID string) (int, error) {
	m.iamMockStore.mu.Lock()
	defer m.iamMockStore.mu.Unlock()
	n := 0
	for _, tok := range m.iamMockStore.tokensByID {
		if tok.TenantID == tenantID && tok.RevokedAt == nil {
			n++
		}
	}
	return n, nil
}

func (m *tenantSettingsMockStore) CountLocalUsersForTenant(_ context.Context, tenantID string) (int, error) {
	m.iamMockStore.mu.Lock()
	defer m.iamMockStore.mu.Unlock()
	n := 0
	for _, u := range m.iamMockStore.users {
		if u.TenantID == tenantID {
			n++
		}
	}
	return n, nil
}

func TestTenantSettingsBrandingIsolationAndValidation(t *testing.T) {
	st := newTenantSettingsMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	// GET defaults for any authenticated caller.
	rec := httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodGet, "/api/tenant/settings", "", "viewer", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("default settings: %d %s", rec.Code, rec.Body.String())
	}
	var defaults store.TenantSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &defaults); err != nil {
		t.Fatal(err)
	}
	if defaults.TenantID != "tenant-a" || defaults.PrimaryColor != "#11845b" || defaults.MaxAPITokens != 0 || defaults.APIRateLimitPerMinute != 0 || !defaults.ConsentLLMProcessing || !defaults.ConsentBinaryAnalysis || !defaults.ConsentMemoryScraping || defaults.DataRegion != "" {
		t.Fatalf("default settings = %+v", defaults)
	}

	// Viewer/operator cannot update.
	for _, role := range []string{"viewer", "operator"} {
		rec = httptest.NewRecorder()
		api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings",
			`{"display_name":"Acme SOC","primary_color":"#2f6fed"}`, "u", role, "tenant-a"))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s update: got %d, want 403", role, rec.Code)
		}
	}

	// Admin updates tenant-a branding + quota; tenant-b stays default.
	rec = httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings",
		`{"display_name":" Acme SOC ","primary_color":"#2f6fed","support_email":"soc@acme.example","support_url":"https://support.acme.example","max_api_tokens":2,"max_local_users":1,"api_rate_limit_per_minute":120}`,
		"admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin update: %d %s", rec.Code, rec.Body.String())
	}
	var saved store.TenantSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.DisplayName != "Acme SOC" || saved.PrimaryColor != "#2f6fed" || saved.MaxAPITokens != 2 || saved.MaxLocalUsers != 1 || saved.APIRateLimitPerMinute != 120 || saved.UpdatedBy != "admin-a" || saved.TenantID != "tenant-a" {
		t.Fatalf("saved settings = %+v", saved)
	}
	rec = httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodGet, "/api/tenant/settings", "", "viewer-b", "viewer", "tenant-b"))
	var other store.TenantSettings
	_ = json.Unmarshal(rec.Body.Bytes(), &other)
	if other.TenantID != "tenant-b" || other.DisplayName != "" || other.PrimaryColor != "#11845b" || other.MaxAPITokens != 0 {
		t.Fatalf("tenant-b leaked tenant-a settings: %+v", other)
	}

	// Validation failures do not overwrite saved state.
	badBodies := []string{
		`{"primary_color":"red"}`,
		`{"primary_color":"#12345"}`,
		`{"display_name":"` + strings.Repeat("a", 121) + `"}`,
		`{"support_email":"not-an-email"}`,
		`{"support_url":"javascript:alert(1)"}`,
		`{"support_url":"http://remote.example/x"}`,
		`{"max_api_tokens":-1}`,
		`{"max_local_users":10001}`,
		`{"api_rate_limit_per_minute":-1}`,
		`{"api_rate_limit_per_minute":100001}`,
		`not-json`,
	}
	for _, body := range badBodies {
		rec = httptest.NewRecorder()
		api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings", body, "admin-a", "admin", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid body %q: got %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodGet, "/api/tenant/settings", "", "admin-a", "admin", "tenant-a"))
	var after store.TenantSettings
	_ = json.Unmarshal(rec.Body.Bytes(), &after)
	if after.DisplayName != "Acme SOC" || after.MaxAPITokens != 2 || after.APIRateLimitPerMinute != 120 {
		t.Fatalf("invalid updates changed settings: %+v", after)
	}
	rec = httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings", `{"display_name":"Acme SOC"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"api_rate_limit_per_minute":120`) {
		t.Fatalf("partial update rate limit = %d %s", rec.Code, rec.Body.String())
	}
	foundQuotaAudit := false
	for _, al := range st.iamMockStore.audit {
		if al.Action == "TENANT_SETTINGS_UPDATE" && strings.Contains(al.Details, "api_rate_limit_per_minute=120") {
			foundQuotaAudit = true
		}
	}
	if !foundQuotaAudit {
		t.Fatal("missing tenant quota audit detail")
	}

	// Audit entry is scoped to the tenant.
	st.iamMockStore.mu.Lock()
	defer st.iamMockStore.mu.Unlock()
	found := false
	for _, al := range st.iamMockStore.audit {
		if al.Action == "TENANT_SETTINGS_UPDATE" && al.TenantID == "tenant-a" && al.Username == "admin-a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing TENANT_SETTINGS_UPDATE audit entry: %+v", st.iamMockStore.audit)
	}
}

func TestTenantDataRegionAndLLMConsentSettings(t *testing.T) {
	st := newTenantSettingsMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	rec := httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings",
		`{"display_name":"EU","data_region":" eu-central-1 ","consent_llm_processing":false,"consent_binary_analysis":false,"consent_memory_scraping":false}`,
		"admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("update region/consent: %d %s", rec.Code, rec.Body.String())
	}
	var saved store.TenantSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.DataRegion != "eu-central-1" || saved.ConsentLLMProcessing || saved.ConsentBinaryAnalysis || saved.ConsentMemoryScraping {
		t.Fatalf("saved region/consent = %+v", saved)
	}

	// A legacy/partial PUT without the new fields preserves stored values.
	rec = httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings",
		`{"display_name":"EU SOC"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("partial update: %d %s", rec.Code, rec.Body.String())
	}
	var preserved store.TenantSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &preserved); err != nil {
		t.Fatal(err)
	}
	if preserved.DataRegion != "eu-central-1" || preserved.ConsentLLMProcessing || preserved.ConsentBinaryAnalysis || preserved.ConsentMemoryScraping {
		t.Fatalf("new fields were not preserved: %+v", preserved)
	}

	for _, bad := range []string{
		`{"data_region":"bad region"}`,
		`{"data_region":"` + strings.Repeat("r", 65) + `"}`,
	} {
		rec = httptest.NewRecorder()
		api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings", bad, "admin-a", "admin", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid body %q = %d, want 400", bad, rec.Code)
		}
	}

	// Disabled consent blocks LLM evidence-processing entry points only for that tenant.
	st.settings["tenant-a"] = &preserved
	api2 := &API{store: st, revoked: newRevocationCache()}
	for name, call := range map[string]func(http.ResponseWriter, *http.Request){
		"llmAnalyze":      api2.llmAnalyze,
		"llmAnalyzeBatch": api2.llmAnalyzeBatch,
		"llmProxy":        api2.llmProxy,
	} {
		rec = httptest.NewRecorder()
		method := http.MethodPost
		target := "/api/llm/analyze"
		if name == "llmProxy" {
			target = "/api/llm/proxy"
		} else if name == "llmAnalyzeBatch" {
			target = "/api/llm/analyze/batch"
		}
		call(rec, iamCtxRequest(method, target, `{}`, "op", "operator", "tenant-a"))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "consent_required") {
			t.Fatalf("%s consent disabled = %d %s", name, rec.Code, rec.Body.String())
		}
	}
	// Tenant B defaults to consent enabled and reaches normal disabled-provider handling.
	rec = httptest.NewRecorder()
	api2.llmAnalyze(rec, iamCtxRequest(http.MethodPost, "/api/llm/analyze", `{}`, "op", "operator", "tenant-b"))
	if rec.Code == http.StatusForbidden {
		t.Fatalf("tenant-b should not be blocked by tenant-a consent: %d %s", rec.Code, rec.Body.String())
	}

	// llm status reports consent and region.
	rec = httptest.NewRecorder()
	api2.llmStatus(rec, iamCtxRequest(http.MethodGet, "/api/llm/status", "", "viewer", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"consent_llm_processing":false`) || !strings.Contains(rec.Body.String(), `"data_region":"eu-central-1"`) {
		t.Fatalf("llm status = %d %s", rec.Code, rec.Body.String())
	}

	st.iamMockStore.mu.Lock()
	audits := append([]store.AuditLog(nil), st.iamMockStore.audit...)
	st.iamMockStore.mu.Unlock()
	found := false
	for _, al := range audits {
		if al.Action == "TENANT_SETTINGS_UPDATE" && strings.Contains(al.Details, "data_region=eu-central-1 consent_llm_processing=false") {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit missing data_region/consent fields: %+v", audits)
	}
}

func TestTenantLegalHoldValidationNormalizationAndAudit(t *testing.T) {
	st := newTenantSettingsMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	for _, body := range []string{
		`{"legal_hold":true}`,
		`{"legal_hold":true,"legal_hold_reason":"   "}`,
		`{"legal_hold":true,"legal_hold_reason":"` + strings.Repeat("r", 257) + `"}`,
	} {
		rec := httptest.NewRecorder()
		api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings", body, "admin-a", "admin", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid legal hold body %q: got %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings",
		`{"legal_hold":true,"legal_hold_reason":" Litigation hold 2027 "}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("enable legal hold: %d %s", rec.Code, rec.Body.String())
	}
	var held store.TenantSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &held); err != nil {
		t.Fatal(err)
	}
	if !held.LegalHold || held.LegalHoldReason != "Litigation hold 2027" {
		t.Fatalf("held settings = %+v", held)
	}
	rec = httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodGet, "/api/tenant/settings", "", "viewer-a", "viewer", "tenant-a"))
	var fetched store.TenantSettings
	if rec.Code != http.StatusOK {
		t.Fatalf("GET held settings: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &fetched); err != nil {
		t.Fatal(err)
	}
	if !fetched.LegalHold || fetched.LegalHoldReason != "Litigation hold 2027" {
		t.Fatalf("fetched held settings = %+v", fetched)
	}
	// Tenant-b remains unaffected.
	rec = httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodGet, "/api/tenant/settings", "", "viewer-b", "viewer", "tenant-b"))
	var other store.TenantSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &other); err != nil {
		t.Fatal(err)
	}
	if other.LegalHold || other.LegalHoldReason != "" {
		t.Fatalf("tenant-b leaked legal hold: %+v", other)
	}
	// Releasing the hold clears the reason and audits the transition.
	rec = httptest.NewRecorder()
	api.tenantSettings(rec, iamCtxRequest(http.MethodPut, "/api/tenant/settings",
		`{"legal_hold":false,"legal_hold_reason":"ignored when released"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("release legal hold: %d %s", rec.Code, rec.Body.String())
	}
	var released store.TenantSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &released); err != nil {
		t.Fatal(err)
	}
	if released.LegalHold || released.LegalHoldReason != "" {
		t.Fatalf("released settings = %+v", released)
	}
	st.iamMockStore.mu.Lock()
	audits := append([]store.AuditLog(nil), st.iamMockStore.audit...)
	st.iamMockStore.mu.Unlock()
	var sawEnable, sawRelease bool
	for _, al := range audits {
		if al.Action == "TENANT_SETTINGS_UPDATE" && al.TenantID == "tenant-a" {
			if strings.Contains(al.Details, "legal_hold=true legal_hold_reason=Litigation hold 2027") {
				sawEnable = true
			}
			if strings.Contains(al.Details, "legal_hold=false") {
				sawRelease = true
			}
		}
	}
	if !sawEnable || !sawRelease {
		t.Fatalf("legal hold audit entries missing: %+v", audits)
	}
}

func TestTenantQuotasEnforcedForUsersAndTokens(t *testing.T) {
	st := newTenantSettingsMockStore()
	st.settings["tenant-a"] = &store.TenantSettings{TenantID: "tenant-a", PrimaryColor: "#11845b", MaxLocalUsers: 1, MaxAPITokens: 1}
	api := &API{store: st, revoked: newRevocationCache()}

	// First local user succeeds, second exceeds max_local_users=1.
	rec := httptest.NewRecorder()
	api.adminUsers(rec, iamCtxRequest(http.MethodPost, "/api/admin/users",
		`{"username":"user-a1","password":"correct-horse-battery","role":"viewer"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("first user: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.adminUsers(rec, iamCtxRequest(http.MethodPost, "/api/admin/users",
		`{"username":"user-a2","password":"correct-horse-battery","role":"viewer"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("second user over quota: got %d, want 409 (%s)", rec.Code, rec.Body.String())
	}
	// Updating the existing user is not blocked by the user-count quota.
	rec = httptest.NewRecorder()
	api.adminUsers(rec, iamCtxRequest(http.MethodPost, "/api/admin/users",
		`{"username":"user-a1","role":"operator"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("update existing user at quota: %d %s", rec.Code, rec.Body.String())
	}
	// Tenant-b has no quota and can still create users.
	rec = httptest.NewRecorder()
	api.adminUsers(rec, iamCtxRequest(http.MethodPost, "/api/admin/users",
		`{"username":"user-b1","password":"correct-horse-battery","role":"viewer"}`, "admin-b", "admin", "tenant-b"))
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant-b user: %d %s", rec.Code, rec.Body.String())
	}

	// API token quota: first token created, second rejected with 409.
	rec = httptest.NewRecorder()
	api.adminAPITokens(rec, iamCtxRequest(http.MethodPost, "/api/admin/api-tokens",
		`{"name":"ci-1","role":"viewer"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("first token: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.adminAPITokens(rec, iamCtxRequest(http.MethodPost, "/api/admin/api-tokens",
		`{"name":"ci-2","role":"viewer"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("second token over quota: got %d, want 409 (%s)", rec.Code, rec.Body.String())
	}
	// Revoking a token frees quota for a new one.
	rec = httptest.NewRecorder()
	api.adminAPITokens(rec, iamCtxRequest(http.MethodGet, "/api/admin/api-tokens", "", "admin-a", "admin", "tenant-a"))
	var list []store.APIToken
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 1 {
		t.Fatalf("token list = %+v err=%v", list, err)
	}
	rec = httptest.NewRecorder()
	api.adminAPITokens(rec, iamCtxRequest(http.MethodDelete, "/api/admin/api-tokens?id="+list[0].TokenID, "", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke token: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.adminAPITokens(rec, iamCtxRequest(http.MethodPost, "/api/admin/api-tokens",
		`{"name":"ci-2","role":"viewer"}`, "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("token after revoke: %d %s", rec.Code, rec.Body.String())
	}
}

func TestTenantRequestQuotaGuard(t *testing.T) {
	st := newTenantSettingsMockStore()
	st.settings["tenant-a"] = &store.TenantSettings{TenantID: "tenant-a", APIRateLimitPerMinute: 2}
	api := &API{store: st}
	nextCalls := 0
	guard := api.tenantRequestQuotaGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalls++
		w.WriteHeader(http.StatusOK)
	}))
	do := func(tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/assets", nil)
		if tenant != "" {
			req = req.WithContext(context.WithValue(req.Context(), TenantContextKey, tenant))
		}
		w := httptest.NewRecorder()
		guard.ServeHTTP(w, req)
		return w
	}
	for i := 0; i < 2; i++ {
		w := do("tenant-a")
		if w.Code != http.StatusOK {
			t.Fatalf("request %d = %d %s", i+1, w.Code, w.Body.String())
		}
		if w.Header().Get("X-Tenant-RateLimit-Limit") != "2" ||
			w.Header().Get("X-Tenant-RateLimit-Remaining") != fmt.Sprintf("%d", 1-i) ||
			w.Header().Get("X-Tenant-RateLimit-Reset") == "" {
			t.Fatalf("request %d headers = %v", i+1, w.Header())
		}
	}
	w := do("tenant-a")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("X-Tenant-RateLimit-Remaining") != "0" ||
		w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "tenant rate limit exceeded") {
		t.Fatalf("third request = %d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	if nextCalls != 2 {
		t.Fatalf("next handler calls = %d, want 2", nextCalls)
	}
	for i := 0; i < 4; i++ {
		if w := do("tenant-b"); w.Code != http.StatusOK || w.Header().Get("X-Tenant-RateLimit-Limit") != "" {
			t.Fatalf("tenant-b request %d = %d headers=%v", i+1, w.Code, w.Header())
		}
	}
	if w := do(""); w.Code != http.StatusOK {
		t.Fatalf("unauthenticated path = %d", w.Code)
	}
	if nextCalls != 7 {
		t.Fatalf("next handler calls = %d, want 7", nextCalls)
	}
	broken := &API{store: &failingTenantSettingsStore{handlerMockStore: &handlerMockStore{}}}
	brokenCalls := 0
	brokenGuard := broken.tenantRequestQuotaGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokenCalls++
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/assets", nil)
	req = req.WithContext(context.WithValue(req.Context(), TenantContextKey, "tenant-a"))
	bw := httptest.NewRecorder()
	brokenGuard.ServeHTTP(bw, req)
	if bw.Code != http.StatusOK || brokenCalls != 1 {
		t.Fatalf("store error guard = %d calls=%d", bw.Code, brokenCalls)
	}
}

type failingTenantSettingsStore struct {
	*handlerMockStore
}

func (m *failingTenantSettingsStore) GetTenantSettings(context.Context, string) (*store.TenantSettings, error) {
	return nil, errors.New("settings store unavailable")
}
