package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type memoryTenantLLMStore struct {
	handlerMockStore
	mu        sync.Mutex
	configs   map[string]*store.TenantLLMConfig
	audits    []store.AuditLog
	dataKeys  map[string]map[string]*store.TenantDataKey
	activeKey map[string]string
}

func newMemoryTenantLLMStore() *memoryTenantLLMStore {
	return &memoryTenantLLMStore{
		configs:   map[string]*store.TenantLLMConfig{},
		dataKeys:  map[string]map[string]*store.TenantDataKey{},
		activeKey: map[string]string{},
	}
}

func (m *memoryTenantLLMStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func (m *memoryTenantLLMStore) GetTenantLLMConfig(_ context.Context, tenantID string) (*store.TenantLLMConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.configs[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copyC := *c
	return &copyC, nil
}

func (m *memoryTenantLLMStore) UpsertTenantLLMConfig(_ context.Context, tenantID string, c *store.TenantLLMConfig, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copyC := *c
	copyC.TenantID = tenantID
	m.configs[tenantID] = &copyC
	return nil
}

func (m *memoryTenantLLMStore) DeleteTenantLLMConfig(_ context.Context, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.configs, tenantID)
	return nil
}

func newTenantLLMTestAPI(st store.Store) *API {
	cfg := config.Config{
		CommandSigningKey:   []byte("0123456789abcdef0123456789abcdef"),
		SecretEncryptionKey: []byte("fedcba9876543210fedcba9876543210"),
		LLM: config.LLMConfig{
			BaseURL: "https://env.example/v1", APIKeyValue: "env-key", CapabilityMode: "analysis_only",
			ModelAnalysis: "env-analysis", ModelRemediation: "env-remediation", TimeoutSeconds: 30,
			MaxTokensPerDay: 4000, MaxTokensPerUserPerDay: 1000,
			InputCostPerMillionUSD: 0.5, OutputCostPerMillionUSD: 1.5, MaxCostUSDPerDay: 10,
		},
	}
	return &API{store: st, cfg: cfg}
}

func TestTenantLLMConfigValidationMaskingPreservationAndAudit(t *testing.T) {
	st := newMemoryTenantLLMStore()
	api := newTenantLLMTestAPI(st)

	// GET before override reports effective env config (source env, no secret).
	w := httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodGet, "/api/tenant/llm-config", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("GET env fallback: %d %s", w.Code, w.Body.String())
	}
	var envResp tenantLLMConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &envResp); err != nil {
		t.Fatal(err)
	}
	if envResp.ConfigSource != "env" || !envResp.APIKeyConfigured || envResp.BaseURL != "https://env.example/v1" ||
		envResp.MaxTokensPerDay != 4000 || envResp.MaxTokensPerUserPerDay != 1000 ||
		envResp.InputCostPerMillionUSD != 0.5 || envResp.OutputCostPerMillionUSD != 1.5 || envResp.MaxCostUSDPerDay != 10 {
		t.Fatalf("env fallback response = %+v", envResp)
	}
	if strings.Contains(w.Body.String(), "env-key") || strings.Contains(w.Body.String(), "api_key_ciphertext") {
		t.Fatalf("env response leaked secret/ciphertext field: %s", w.Body.String())
	}

	// Non-admin writes are rejected.
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		w = httptest.NewRecorder()
		api.tenantLLMConfig(w, iamCtxRequest(method, "/api/tenant/llm-config", `{}`, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s by operator: got %d, want 403", method, w.Code)
		}
	}

	// Validation failures.
	badBodies := []string{
		`not-json`,
		`{"capability_mode":"bogus"}`,
		`{"enabled":true,"base_url":"https://provider.example/v1"}`,
		`{"enabled":true,"base_url":"http://remote.example/v1","api_key":"k"}`,
		`{"enabled":true,"base_url":"http://169.254.169.254/latest","api_key":"k"}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","max_requests_per_minute":-1}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","max_requests_per_minute":10001}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","max_tokens_per_request":-1}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","max_tokens_per_day":-1}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","max_tokens_per_day":100000001}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","max_tokens_per_user_per_day":-1}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","input_cost_per_million_usd":-1}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","output_cost_per_million_usd":1000001}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","max_cost_usd_per_day":-1}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","max_cost_usd_per_day":10}`,
		`{"enabled":true,"base_url":"https://provider.example/v1","api_key":"k","timeout_seconds":2}`,
	}
	for _, body := range badBodies {
		w = httptest.NewRecorder()
		api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config", body, "admin-a", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad body %s: got %d %s, want 400", body, w.Code, w.Body.String())
		}
	}

	// Valid create with API key; response masks the key and stores ciphertext only.
	putBody := `{"enabled":true,"capability_mode":"suggest_remediation","base_url":"https://provider.example/v1/","api_key":"unit-test-api-key","model_analysis":"m1","model_remediation":"m2","max_requests_per_minute":30,"max_tokens_per_request":1200,"max_tokens_per_day":50000,"max_tokens_per_user_per_day":10000,"input_cost_per_million_usd":1.25,"output_cost_per_million_usd":5,"max_cost_usd_per_day":50,"timeout_seconds":45}`
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config", putBody, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT valid: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "unit-test-api-key") || strings.Contains(w.Body.String(), "v1:") ||
		strings.Contains(w.Body.String(), "api_key_ciphertext") {
		t.Fatalf("PUT response leaked secret/ciphertext: %s", w.Body.String())
	}
	var putResp tenantLLMConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &putResp); err != nil {
		t.Fatal(err)
	}
	if !putResp.APIKeyConfigured || putResp.ConfigSource != "tenant" || putResp.BaseURL != "https://provider.example/v1" ||
		putResp.MaxRequestsPerMinute != 30 || putResp.MaxTokensPerDay != 50000 || putResp.MaxTokensPerUserPerDay != 10000 ||
		putResp.InputCostPerMillionUSD != 1.25 || putResp.OutputCostPerMillionUSD != 5 || putResp.MaxCostUSDPerDay != 50 ||
		putResp.TimeoutSeconds != 45 || !putResp.Enabled || putResp.TenantID != "tenant-a" {
		t.Fatalf("PUT response = %+v", putResp)
	}
	stored, err := st.GetTenantLLMConfig(context.Background(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if stored.APIKeyCiphertext == "" || strings.Contains(stored.APIKeyCiphertext, "unit-test-api-key") {
		t.Fatalf("stored ciphertext invalid: %q", stored.APIKeyCiphertext)
	}
	if !strings.HasPrefix(stored.APIKeyCiphertext, "v2:") {
		t.Fatalf("expected envelope v2 ciphertext, got %q", stored.APIKeyCiphertext)
	}
	envPlain, envErr := api.decryptTenantField(context.Background(), "tenant-a", stored.APIKeyCiphertext)
	if envErr != nil || envPlain != "unit-test-api-key" {
		t.Fatalf("envelope decrypt = %q err=%v", envPlain, envErr)
	}

	// Tenant isolation: tenant-b still sees env config.
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodGet, "/api/tenant/llm-config", "", "admin-b", "admin", "tenant-b"))
	if !strings.Contains(w.Body.String(), `"config_source":"env"`) {
		t.Fatalf("tenant-b response = %s", w.Body.String())
	}

	// Updating without api_key preserves the existing ciphertext (rotation=false).
	updateBody := `{"enabled":true,"capability_mode":"analysis_only","base_url":"https://provider.example/v2","max_requests_per_minute":10,"timeout_seconds":20}`
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config", updateBody, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT update: %d %s", w.Code, w.Body.String())
	}
	stored2, _ := st.GetTenantLLMConfig(context.Background(), "tenant-a")
	if stored2.APIKeyCiphertext != stored.APIKeyCiphertext {
		t.Fatal("api_key omitted overwrote stored ciphertext")
	}
	if stored2.BaseURL != "https://provider.example/v2" || stored2.CapabilityMode != "analysis_only" || stored2.ModelAnalysis != "m1" {
		t.Fatalf("update stored = %+v", stored2)
	}

	// Clearing the key while enabled is rejected; disabling with clear succeeds.
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config", `{"enabled":true,"capability_mode":"analysis_only","base_url":"https://provider.example/v2","clear_api_key":true}`, "admin-a", "admin", "tenant-a"))
	// omit api_key keep? clear_api_key with enabled -> 400.
	if w.Code != http.StatusBadRequest {
		t.Fatalf("clear key while enabled: got %d, want 400", w.Code)
	}
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config", `{"enabled":false,"capability_mode":"disabled","clear_api_key":true}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("disable+clear: %d %s", w.Code, w.Body.String())
	}
	stored3, _ := st.GetTenantLLMConfig(context.Background(), "tenant-a")
	if stored3.APIKeyCiphertext != "" || stored3.Enabled {
		t.Fatalf("clear/disable stored = %+v", stored3)
	}

	// DELETE removes the override and falls back to env.
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodDelete, "/api/tenant/llm-config", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"config_source":"env"`) {
		t.Fatalf("DELETE: %d %s", w.Code, w.Body.String())
	}
	if _, err := st.GetTenantLLMConfig(context.Background(), "tenant-a"); err == nil {
		t.Fatal("config still present after DELETE")
	}
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPatch, "/api/tenant/llm-config", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH: got %d, want 405", w.Code)
	}

	// Audit trail records updates/deletes without the secret.
	st.mu.Lock()
	defer st.mu.Unlock()
	seenUpdate, seenDelete := false, false
	for _, al := range st.audits {
		if al.Action == "TENANT_LLM_CONFIG_UPDATE" && al.TenantID == "tenant-a" {
			seenUpdate = true
			if strings.Contains(al.Details, "unit-test-api-key") || strings.Contains(al.Details, "v1:") {
				t.Fatalf("audit leaked secret: %+v", al)
			}
		}
		if al.Action == "TENANT_LLM_CONFIG_DELETE" && al.TenantID == "tenant-a" {
			seenDelete = true
		}
	}
	if !seenUpdate || !seenDelete {
		t.Fatalf("missing audit events: %+v", st.audits)
	}
}

func TestTenantLLMEffectiveConfigAndServiceResolution(t *testing.T) {
	st := newMemoryTenantLLMStore()
	api := newTenantLLMTestAPI(st)
	ctx := context.Background()

	// Seed tenant-a enabled config with encrypted key.
	cipher, err := encryptTenantSecret(api.tenantSecretKey(), "tenant-a-key")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTenantLLMConfig(ctx, "tenant-a", &store.TenantLLMConfig{
		TenantID: "tenant-a", Enabled: true, CapabilityMode: "analysis_only",
		BaseURL: "https://tenant-a.example/v1/", APIKeyCiphertext: cipher,
		ModelAnalysis: "ta-model", ModelRemediation: "ta-rem", TimeoutSeconds: 15,
		MaxRequestsPerMinute: 5, MaxTokensPerRequest: 500, MaxTokensPerDay: 5000, MaxTokensPerUserPerDay: 1000,
		InputCostPerMillionUSD: 1, OutputCostPerMillionUSD: 2, MaxCostUSDPerDay: 20,
	}, "admin"); err != nil {
		t.Fatal(err)
	}
	eff, source, has, err := api.effectiveLLMConfigForTenant(ctx, "tenant-a")
	if err != nil || source != "tenant" || !has {
		t.Fatalf("effective tenant-a: source=%q has=%v err=%v", source, has, err)
	}
	if eff.BaseURL != "https://tenant-a.example/v1" || eff.APIKey() != "tenant-a-key" ||
		eff.ModelAnalysis != "ta-model" || eff.ModelRemediation != "ta-rem" || eff.TimeoutSeconds != 15 ||
		eff.MaxRequestsPerMinute != 5 || eff.MaxTokensPerRequest != 500 ||
		eff.MaxTokensPerDay != 5000 || eff.MaxTokensPerUserPerDay != 1000 ||
		eff.InputCostPerMillionUSD != 1 || eff.OutputCostPerMillionUSD != 2 || eff.MaxCostUSDPerDay != 20 ||
		eff.TenantID != "tenant-a" {
		t.Fatalf("effective config = %+v", eff)
	}
	svcA := api.llmServiceForTenant(ctx, "tenant-a")
	if !svcA.IsEnabled() || svcA.Mode() != "analysis_only" {
		t.Fatalf("tenant-a service mode=%s enabled=%v", svcA.Mode(), svcA.IsEnabled())
	}
	// Cached per tenant.
	if api.llmServiceForTenant(ctx, "tenant-a") != svcA {
		t.Fatal("tenant service not cached")
	}
	// Tenant-b has no override and falls back to env service.
	effB, sourceB, hasB, err := api.effectiveLLMConfigForTenant(ctx, "tenant-b")
	if err != nil || sourceB != "env" || hasB || effB.BaseURL != "https://env.example/v1" || effB.APIKey() != "env-key" {
		t.Fatalf("effective tenant-b = %+v source=%q has=%v err=%v", effB, sourceB, hasB, err)
	}
	svcB := api.llmServiceForTenant(ctx, "tenant-b")
	if !svcB.IsEnabled() {
		t.Fatal("tenant-b env service should be enabled")
	}
	if svcB == svcA {
		t.Fatal("tenant-a service reused for tenant-b")
	}

	// Disabled tenant config overrides the enabled env config (fail closed).
	if err := st.UpsertTenantLLMConfig(ctx, "tenant-c", &store.TenantLLMConfig{
		TenantID: "tenant-c", Enabled: false, CapabilityMode: "disabled", BaseURL: "https://unused.example",
	}, "admin"); err != nil {
		t.Fatal(err)
	}
	effC, sourceC, _, err := api.effectiveLLMConfigForTenant(ctx, "tenant-c")
	if err != nil || sourceC != "tenant" || effC.CapabilityMode != "disabled" || effC.BaseURL != "" {
		t.Fatalf("disabled tenant config = %+v source=%q err=%v", effC, sourceC, err)
	}
	if svcC := api.llmServiceForTenant(ctx, "tenant-c"); svcC.IsEnabled() {
		t.Fatal("disabled tenant service should not be enabled")
	}

	// Corrupt ciphertext fails closed and logs an error path.
	if err := st.UpsertTenantLLMConfig(ctx, "tenant-d", &store.TenantLLMConfig{
		TenantID: "tenant-d", Enabled: true, CapabilityMode: "analysis_only",
		BaseURL: "https://tenant-d.example/v1", APIKeyCiphertext: "v1:invalid",
	}, "admin"); err != nil {
		t.Fatal(err)
	}
	effD, sourceD, _, err := api.effectiveLLMConfigForTenant(ctx, "tenant-d")
	if err == nil || sourceD != "tenant" || effD.CapabilityMode != "disabled" {
		t.Fatalf("corrupt ciphertext = %+v source=%q err=%v", effD, sourceD, err)
	}
	if svcD := api.llmServiceForTenant(ctx, "tenant-d"); svcD.IsEnabled() {
		t.Fatal("corrupt tenant config service must fail closed")
	}

	// Cache invalidation on update returns a fresh service.
	api.invalidateTenantLLMService("tenant-a")
	if api.llmServiceForTenant(ctx, "tenant-a") == svcA {
		t.Fatal("invalidateTenantLLMService kept stale service")
	}
}

func TestTenantLLMProxyAndTestConnectionUseTenantConfig(t *testing.T) {
	st := newMemoryTenantLLMStore()
	api := newTenantLLMTestAPI(st)
	ctx := context.Background()

	var gotAuth, gotPath, gotBody string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		if r.Method == http.MethodGet && r.URL.Path == "/v1/models" {
			_, _ = w.Write([]byte(`{"data":[{"id":"tenant-analysis"},{"id":"tenant-remediation"}]}`))
			return
		}
		buf, _ := io.ReadAll(r.Body)
		gotBody = string(buf)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer provider.Close()

	cipher, err := encryptTenantSecret(api.tenantSecretKey(), "tenant-only-key")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTenantLLMConfig(ctx, "tenant-a", &store.TenantLLMConfig{
		TenantID: "tenant-a", Enabled: true, CapabilityMode: "suggest_remediation",
		BaseURL: provider.URL + "/v1", APIKeyCiphertext: cipher,
		ModelAnalysis: "tenant-analysis", ModelRemediation: "tenant-remediation", TimeoutSeconds: 10,
	}, "admin"); err != nil {
		t.Fatal(err)
	}

	// Raw proxy uses tenant provider URL/key, not the env values.
	w := httptest.NewRecorder()
	req := iamCtxRequest(http.MethodPost, "/api/llm/proxy", `{"model":"tenant-analysis","messages":[]}`, "op-a", "operator", "tenant-a")
	api.llmProxy(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("tenant proxy: %d %s", w.Code, w.Body.String())
	}
	if gotPath != "/v1/chat/completions" || gotAuth != "Bearer tenant-only-key" || !strings.Contains(gotBody, "tenant-analysis") {
		t.Fatalf("provider saw path=%q auth=%q body=%q", gotPath, gotAuth, gotBody)
	}

	// Test-connection uses tenant config and catalog models.
	w = httptest.NewRecorder()
	api.llmTestConnection(w, iamCtxRequest(http.MethodPost, "/api/llm/test-connection", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("test connection: %d %s", w.Code, w.Body.String())
	}
	var testRes map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &testRes); err != nil {
		t.Fatal(err)
	}
	if testRes["ok"] != true || testRes["base_url"] != provider.URL+"/v1" || testRes["model_analysis"] != "tenant-analysis" ||
		testRes["model_analysis_available"] != true {
		t.Fatalf("test connection response = %v", testRes)
	}
	if gotAuth != "Bearer tenant-only-key" || gotPath != "/v1/models" {
		t.Fatalf("test connection provider saw path=%q auth=%q", gotPath, gotAuth)
	}

	// Disabled tenant config overrides env and blocks proxy.
	_ = st.UpsertTenantLLMConfig(ctx, "tenant-a", &store.TenantLLMConfig{
		TenantID: "tenant-a", Enabled: false, CapabilityMode: "disabled",
	}, "admin")
	api.invalidateTenantLLMService("tenant-a")
	w = httptest.NewRecorder()
	api.llmProxy(w, iamCtxRequest(http.MethodPost, "/api/llm/proxy", `{}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled tenant proxy: got %d, want 503", w.Code)
	}
}

func TestTenantLLMStatusUsesTenantConfig(t *testing.T) {
	st := newMemoryTenantLLMStore()
	api := newTenantLLMTestAPI(st)
	ctx := context.Background()
	cipher, _ := encryptTenantSecret(api.tenantSecretKey(), "status-key")
	_ = st.UpsertTenantLLMConfig(ctx, "tenant-a", &store.TenantLLMConfig{
		TenantID: "tenant-a", Enabled: true, CapabilityMode: "suggest_remediation",
		BaseURL: "https://tenant-a.example/v1", APIKeyCiphertext: cipher,
		ModelAnalysis: "ta-analysis", ModelRemediation: "ta-remediation", TimeoutSeconds: 30,
	}, "admin")
	w := httptest.NewRecorder()
	api.llmStatus(w, iamCtxRequest(http.MethodGet, "/api/llm/status", "", "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("llmStatus: %d %s", w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["config_source"] != "tenant" || out["tenant_configured"] != true || out["enabled"] != true ||
		out["capability_mode"] != "suggest_remediation" || out["model_analysis"] != "ta-analysis" ||
		out["api_key_configured"] != true || strings.Contains(w.Body.String(), "status-key") {
		t.Fatalf("llmStatus tenant response = %v", out)
	}
}

func TestTenantLLMAirGappedAndPerUserCostBudget(t *testing.T) {
	st := newMemoryTenantLLMStore()
	api := newTenantLLMTestAPI(st)

	bad := []struct {
		body string
		text string
	}{
		{`{"enabled":true,"air_gapped":true,"base_url":"http://8.8.8.8/v1"}`, "air_gapped"},
		{`{"enabled":true,"air_gapped":true,"base_url":"http://169.254.169.254/latest"}`, "air_gapped"},
		{`{"enabled":true,"base_url":"http://127.0.0.1:11434/v1","api_key":"k","max_cost_usd_per_user_per_day":10}`, "max_cost_usd_per_user_per_day requires"},
		{`{"enabled":true,"base_url":"http://127.0.0.1:11434/v1","api_key":"k","max_cost_usd_per_user_per_day":-1}`, "cost fields must be between"},
		{`{"enabled":true,"base_url":"http://127.0.0.1:11434/v1","api_key":"k","max_cost_usd_per_user_per_day":1000001}`, "cost fields must be between"},
	}
	for _, tc := range bad {
		w := httptest.NewRecorder()
		api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config", tc.body, "admin-c", "admin", "tenant-c"))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.text) {
			t.Fatalf("bad body %s: got %d %s, want 400 containing %q", tc.body, w.Code, w.Body.String(), tc.text)
		}
	}

	// Air-gapped local provider: no API key needed, http loopback allowed, per-user USD cap stored.
	putBody := `{"enabled":true,"capability_mode":"analysis_only","air_gapped":true,"base_url":"http://127.0.0.1:11434/v1/","model_analysis":"local-llama","input_cost_per_million_usd":0.2,"output_cost_per_million_usd":0.8,"max_cost_usd_per_day":5,"max_cost_usd_per_user_per_day":1.5,"timeout_seconds":60}`
	w := httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config", putBody, "admin-c", "admin", "tenant-c"))
	if w.Code != http.StatusOK {
		t.Fatalf("air-gapped PUT: %d %s", w.Code, w.Body.String())
	}
	var resp tenantLLMConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.AirGapped || resp.MaxCostUSDPerUserPerDay != 1.5 || resp.MaxCostUSDPerDay != 5 ||
		resp.APIKeyConfigured || resp.BaseURL != "http://127.0.0.1:11434/v1" || !resp.Enabled {
		t.Fatalf("air-gapped response = %+v", resp)
	}
	stored, err := st.GetTenantLLMConfig(context.Background(), "tenant-c")
	if err != nil {
		t.Fatal(err)
	}
	if !stored.AirGapped || stored.MaxCostUSDPerUserPerDay != 1.5 || stored.APIKeyCiphertext != "" {
		t.Fatalf("stored air-gapped config = %+v", stored)
	}
	foundAudit := false
	for _, al := range st.audits {
		if al.Action == "TENANT_LLM_CONFIG_UPDATE" && strings.Contains(al.Details, "air_gapped=true") &&
			strings.Contains(al.Details, "max_cost_usd_per_user_per_day=1.5000") {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("missing air-gapped/per-user cost audit details: %+v", st.audits)
	}
	eff, source, present, err := api.effectiveLLMConfigForTenant(context.Background(), "tenant-c")
	if err != nil || source != "tenant" || !present {
		t.Fatalf("effective air-gapped config source=%q present=%t err=%v", source, present, err)
	}
	if !eff.AirGapped || eff.MaxCostUSDPerUserPerDay != 1.5 || eff.BaseURL != "http://127.0.0.1:11434/v1" ||
		eff.CapabilityMode != "analysis_only" || eff.ModelAnalysis != "local-llama" || eff.APIKeyValue != "" {
		t.Fatalf("effective air-gapped config = %+v", eff)
	}
	// Cleanup tenant-c override; tenant-d still rejects enabled without key outside air-gapped mode.
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodDelete, "/api/tenant/llm-config", "", "admin-c", "admin", "tenant-c"))
	if w.Code != http.StatusOK {
		t.Fatalf("delete tenant-c config: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config", `{"enabled":true,"air_gapped":false,"base_url":"https://provider.example/v1"}`, "admin-d", "admin", "tenant-d"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "api_key is required") {
		t.Fatalf("non-air-gapped enabled without key: %d %s", w.Code, w.Body.String())
	}
}

func copyTenantDataKey(k *store.TenantDataKey) *store.TenantDataKey {
	copied := *k
	if k.RetiredAt != nil {
		t := *k.RetiredAt
		copied.RetiredAt = &t
	}
	return &copied
}

func (m *memoryTenantLLMStore) GetActiveTenantDataKey(_ context.Context, tenantID string) (*store.TenantDataKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keyID := m.activeKey[tenantID]
	if keyID == "" {
		return nil, pgx.ErrNoRows
	}
	k := m.dataKeys[tenantID][keyID]
	if k == nil {
		return nil, pgx.ErrNoRows
	}
	return copyTenantDataKey(k), nil
}

func (m *memoryTenantLLMStore) GetTenantDataKey(_ context.Context, tenantID, keyID string) (*store.TenantDataKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.dataKeys[tenantID][keyID]
	if k == nil {
		return nil, pgx.ErrNoRows
	}
	return copyTenantDataKey(k), nil
}

func (m *memoryTenantLLMStore) CreateOrGetTenantDataKey(_ context.Context, tenantID, keyID, wrappedKey, createdBy string) (*store.TenantDataKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if active := m.activeKey[tenantID]; active != "" {
		if k := m.dataKeys[tenantID][active]; k != nil {
			return copyTenantDataKey(k), nil
		}
	}
	if m.dataKeys[tenantID] == nil {
		m.dataKeys[tenantID] = map[string]*store.TenantDataKey{}
	}
	k := &store.TenantDataKey{
		TenantID: tenantID, KeyID: keyID, WrappedKey: wrappedKey, Status: "active",
		CreatedBy: createdBy, CreatedAt: time.Now().UTC(),
	}
	m.dataKeys[tenantID][keyID] = k
	m.activeKey[tenantID] = keyID
	return copyTenantDataKey(k), nil
}

func (m *memoryTenantLLMStore) RotateTenantDataKey(_ context.Context, tenantID, newKeyID, wrappedKey, createdBy string) (*store.TenantDataKey, *store.TenantDataKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dataKeys[tenantID] == nil {
		m.dataKeys[tenantID] = map[string]*store.TenantDataKey{}
	}
	var retired *store.TenantDataKey
	if active := m.activeKey[tenantID]; active != "" {
		if prev := m.dataKeys[tenantID][active]; prev != nil {
			now := time.Now().UTC()
			prev.Status = "retired"
			prev.RetiredAt = &now
			retired = copyTenantDataKey(prev)
		}
	}
	k := &store.TenantDataKey{
		TenantID: tenantID, KeyID: newKeyID, WrappedKey: wrappedKey, Status: "active",
		CreatedBy: createdBy, CreatedAt: time.Now().UTC(),
	}
	m.dataKeys[tenantID][newKeyID] = k
	m.activeKey[tenantID] = newKeyID
	return copyTenantDataKey(k), retired, nil
}

func (m *memoryTenantLLMStore) ListTenantDataKeys(_ context.Context, tenantID string) ([]store.TenantDataKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.TenantDataKey, 0, len(m.dataKeys[tenantID]))
	for _, k := range m.dataKeys[tenantID] {
		out = append(out, *copyTenantDataKey(k))
	}
	// newest first, key_id descending (deterministic)
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt.After(out[i].CreatedAt) || (out[j].CreatedAt.Equal(out[i].CreatedAt) && out[j].KeyID > out[i].KeyID) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, nil
}
