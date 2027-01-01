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

type agentConsentMockStore struct {
	*agentEndpointsMockStore
	hostTenants map[string]string
	settings    *store.TenantSettings
}

func (m *agentConsentMockStore) AssetTenant(_ context.Context, hostUUID string) (string, error) {
	return m.hostTenants[hostUUID], nil
}

func (m *agentConsentMockStore) GetTenantSettings(_ context.Context, tenantID string) (*store.TenantSettings, error) {
	if m.settings != nil {
		c := *m.settings
		c.TenantID = tenantID
		return &c, nil
	}
	return store.DefaultTenantSettings(tenantID), nil
}

func TestAgentConfigEnforcesTenantConsent(t *testing.T) {
	st := &agentConsentMockStore{
		agentEndpointsMockStore: &agentEndpointsMockStore{scanConfig: &store.AgentScanConfig{
			Configured: true, ScanRoots: []string{"/srv/app"}, ScanIntervalSeconds: 900,
			EnableBinaryAnalysis: true, EnableProcessMemoryScraping: true,
		}},
		hostTenants: map[string]string{"host-1": "tenant-a"},
		settings: &store.TenantSettings{
			ConsentLLMProcessing: true, ConsentBinaryAnalysis: false, ConsentMemoryScraping: false,
		},
	}
	api := &API{store: st}

	// GET paths force disabled capabilities off.
	for name, call := range map[string]func(http.ResponseWriter, *http.Request){
		"remote": func(w http.ResponseWriter, r *http.Request) { api.agentRemoteConfig(w, r) },
		"fleet":  func(w http.ResponseWriter, r *http.Request) { api.agentConfig(w, r, "host-1") },
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/agent/config?host_uuid=host-1", nil)
		rr := httptest.NewRecorder()
		call(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s GET = %d %s", name, rr.Code, rr.Body.String())
		}
		var cfg store.AgentScanConfig
		if err := json.Unmarshal(rr.Body.Bytes(), &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.EnableBinaryAnalysis || cfg.EnableProcessMemoryScraping {
			t.Fatalf("%s GET did not apply tenant consent: %+v", name, cfg)
		}
	}

	// PUT requesting disabled capabilities is rejected with consent_required.
	for _, body := range []string{
		`{"scan_roots":["/srv/app"],"enable_binary_analysis":true,"enable_process_memory_scraping":false}`,
		`{"scan_roots":["/srv/app"],"enable_binary_analysis":false,"enable_process_memory_scraping":true}`,
	} {
		req := httptest.NewRequest(http.MethodPut, "/api/agents/host-1/config", strings.NewReader(body))
		req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
		rr := httptest.NewRecorder()
		api.agentConfig(rr, req, "host-1")
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "consent_required") {
			t.Fatalf("PUT %s = %d %s", body, rr.Code, rr.Body.String())
		}
	}

	// Disabled values are accepted; omitted binary field preserves the stored false value.
	st.scanConfig.EnableBinaryAnalysis = false
	st.scanConfig.EnableProcessMemoryScraping = false
	req := httptest.NewRequest(http.MethodPut, "/api/agents/host-1/config", strings.NewReader(`{"scan_roots":["/srv/app"],"enable_process_memory_scraping":false}`))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	rr := httptest.NewRecorder()
	api.agentConfig(rr, req, "host-1")
	if rr.Code != http.StatusOK {
		t.Fatalf("disabled PUT = %d %s", rr.Code, rr.Body.String())
	}
	if st.updatedConfig == nil || st.updatedConfig.EnableBinaryAnalysis || st.updatedConfig.EnableProcessMemoryScraping {
		t.Fatalf("updated config = %+v", st.updatedConfig)
	}

	// With consent enabled, capabilities can be enabled again.
	st.tenantSettingsEnabled()
	st.agentEndpointsMockStore.scanConfig.EnableBinaryAnalysis = false
	st.agentEndpointsMockStore.scanConfig.EnableProcessMemoryScraping = false
	req = httptest.NewRequest(http.MethodPut, "/api/agents/host-1/config", strings.NewReader(`{"scan_roots":["/srv/app"],"enable_binary_analysis":true,"enable_process_memory_scraping":true}`))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	rr = httptest.NewRecorder()
	api.agentConfig(rr, req, "host-1")
	if rr.Code != http.StatusOK || !st.updatedConfig.EnableBinaryAnalysis || !st.updatedConfig.EnableProcessMemoryScraping {
		t.Fatalf("consented PUT = %d config=%+v body=%s", rr.Code, st.updatedConfig, rr.Body.String())
	}
}

func (m *agentConsentMockStore) tenantSettingsEnabled() {
	m.settings = &store.TenantSettings{
		ConsentLLMProcessing: true, ConsentBinaryAnalysis: true, ConsentMemoryScraping: true,
	}
}
