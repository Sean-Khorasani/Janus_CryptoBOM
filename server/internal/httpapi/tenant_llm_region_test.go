package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

type residencyMockStore struct {
	*memoryTenantLLMStore
	settings map[string]*store.TenantSettings
}

func (m *residencyMockStore) GetTenantSettings(_ context.Context, tenantID string) (*store.TenantSettings, error) {
	if s, ok := m.settings[tenantID]; ok {
		c := *s
		return &c, nil
	}
	return store.DefaultTenantSettings(tenantID), nil
}

func TestTenantLLMProviderRegionAndDataResidency(t *testing.T) {
	st := &residencyMockStore{
		memoryTenantLLMStore: newMemoryTenantLLMStore(),
		settings: map[string]*store.TenantSettings{
			"tenant-a": {
				TenantID: "tenant-a", DataRegion: "eu-central-1",
				ConsentLLMProcessing: true, ConsentBinaryAnalysis: true, ConsentMemoryScraping: true,
				PrimaryColor: "#11845b",
			},
		},
	}
	api := newTenantLLMTestAPI(st)
	api.cfg.LLM.ProviderRegion = "us-east-1"

	// Invalid provider_region rejected.
	w := httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config",
		`{"enabled":true,"capability_mode":"analysis_only","base_url":"https://provider.example/v1","api_key":"k","provider_region":"bad region"}`,
		"admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "provider_region") {
		t.Fatalf("invalid provider_region = %d %s", w.Code, w.Body.String())
	}

	// Valid tenant config with matching region overrides mismatched env region.
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config",
		`{"enabled":true,"capability_mode":"analysis_only","base_url":"https://provider.example/v1","api_key":"tenant-key","provider_region":" eu-central-1 "}`,
		"admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save provider_region = %d %s", w.Code, w.Body.String())
	}
	var saved tenantLLMConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.ProviderRegion != "eu-central-1" {
		t.Fatalf("saved provider_region = %q", saved.ProviderRegion)
	}

	w = httptest.NewRecorder()
	api.llmAnalyze(w, iamCtxRequest(http.MethodPost, "/api/llm/analyze", `{}`, "op", "operator", "tenant-a"))
	if w.Code == http.StatusForbidden {
		t.Fatalf("matching tenant region was blocked: %d %s", w.Code, w.Body.String())
	}

	// Change tenant provider region to mismatch -> 403 data_residency_mismatch.
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodPut, "/api/tenant/llm-config",
		`{"enabled":true,"capability_mode":"analysis_only","base_url":"https://provider.example/v1","provider_region":"us-east-1"}`,
		"admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("update provider_region = %d %s", w.Code, w.Body.String())
	}
	for name, call := range map[string]func(http.ResponseWriter, *http.Request){
		"llmAnalyze":      api.llmAnalyze,
		"llmAnalyzeBatch": api.llmAnalyzeBatch,
		"llmProxy":        api.llmProxy,
	} {
		w = httptest.NewRecorder()
		call(w, iamCtxRequest(http.MethodPost, "/api/llm/analyze", `{}`, "op", "operator", "tenant-a"))
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "data_residency_mismatch") ||
			!strings.Contains(w.Body.String(), `"provider_region":"us-east-1"`) {
			t.Fatalf("%s mismatch = %d %s", name, w.Code, w.Body.String())
		}
	}

	// Env fallback region is reported in GET and enforced when no tenant config exists.
	w = httptest.NewRecorder()
	api.tenantLLMConfig(w, iamCtxRequest(http.MethodGet, "/api/tenant/llm-config", "", "admin-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"provider_region":"us-east-1"`) {
		t.Fatalf("env fallback provider_region = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.llmAnalyze(w, iamCtxRequest(http.MethodPost, "/api/llm/analyze", `{}`, "op", "operator", "tenant-b"))
	if w.Code == http.StatusForbidden {
		// tenant-b has no data_region, so residency is not enforced.
		t.Fatalf("unconstrained tenant blocked: %d %s", w.Code, w.Body.String())
	}
}
