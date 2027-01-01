package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type ropaMockStore struct {
	*handlerMockStore
	settings     *store.TenantSettings
	retention    *store.RetentionPolicy
	settingsErr  error
	retentionErr error
}

func (m *ropaMockStore) GetTenantSettings(_ context.Context, tenantID string) (*store.TenantSettings, error) {
	if m.settingsErr != nil {
		return nil, m.settingsErr
	}
	if m.settings != nil {
		c := *m.settings
		c.TenantID = tenantID
		return &c, nil
	}
	return store.DefaultTenantSettings(tenantID), nil
}

func (m *ropaMockStore) GetRetentionPolicyForTenant(_ context.Context, _ string) (*store.RetentionPolicy, error) {
	if m.retentionErr != nil {
		return nil, m.retentionErr
	}
	if m.retention != nil {
		c := *m.retention
		return &c, nil
	}
	return &store.RetentionPolicy{RetentionDays: 90, AutoPurge: true}, nil
}

func (m *ropaMockStore) GetRetentionPolicy(_ context.Context) (*store.RetentionPolicy, error) {
	return m.GetRetentionPolicyForTenant(context.Background(), "default")
}

func TestTenantROPAActivitiesConsentAndRedaction(t *testing.T) {
	st := &ropaMockStore{
		handlerMockStore: &handlerMockStore{},
		settings: &store.TenantSettings{
			TenantID: "tenant-a", DisplayName: "EU SOC", DataRegion: "eu-central-1",
			LegalHold: true, LegalHoldReason: "case-1",
			ConsentLLMProcessing: true, ConsentBinaryAnalysis: false, ConsentMemoryScraping: false,
		},
		retention: &store.RetentionPolicy{RetentionDays: 45, AutoPurge: false},
	}
	api := &API{
		store: st,
		cfg: config.Config{LLM: config.LLMConfig{
			Enabled: true, BaseURL: "https://llm.example.com/v1", APIKeyValue: "super-secret-llm-key",
			CapabilityMode: "analysis_only", ModelAnalysis: "model-a", ModelRemediation: "model-b",
		}},
	}
	handler := RequireRole([]string{"admin"})(http.HandlerFunc(api.tenantROPA))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/tenant/ropa", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("ROPA = %d, body %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Disposition"), "janus-tenant-tenant-a-ropa.json") {
		t.Fatalf("unexpected headers: %v", w.Header())
	}
	var resp ropaResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.SchemaVersion != "janus-ropa-v1" || resp.TenantID != "tenant-a" || resp.DataRegion != "eu-central-1" || !resp.LegalHold || resp.LegalHoldReason != "case-1" {
		t.Fatalf("unexpected ROPA header: %+v", resp)
	}
	if !resp.Consent.LLMProcessing || resp.Consent.BinaryAnalysis || resp.Consent.MemoryScraping {
		t.Fatalf("unexpected consent: %+v", resp.Consent)
	}
	if resp.Retention["retention_days"] != float64(45) || resp.Retention["auto_purge"] != false {
		t.Fatalf("unexpected retention: %+v", resp.Retention)
	}
	if resp.LLMProcessor["provider"] != "llm.example.com" || resp.LLMProcessor["active"] != true || resp.LLMProcessor["source"] != "env" {
		t.Fatalf("unexpected LLM processor summary: %+v", resp.LLMProcessor)
	}
	activityNames := map[string]ropaActivity{}
	for _, activity := range resp.Activities {
		activityNames[activity.Name] = activity
	}
	for _, name := range []string{"agent_discovery_telemetry", "llm_advisory_analysis", "identity_and_audit", "reporting_and_exports", "agent_binary_and_memory_analysis"} {
		if _, ok := activityNames[name]; !ok {
			t.Fatalf("missing activity %s in %+v", name, activityNames)
		}
	}
	if !activityNames["llm_advisory_analysis"].Active {
		t.Fatal("LLM activity should be active when provider, consent and capability are enabled")
	}
	if activityNames["agent_binary_and_memory_analysis"].Active {
		t.Fatal("binary/memory activity should be inactive when both consents are disabled")
	}
	if resp.DSAREndpoints["export"] != "/api/tenant/data-export" || resp.DSAREndpoints["erase"] != "/api/tenant/data" {
		t.Fatalf("unexpected DSAR endpoints: %+v", resp.DSAREndpoints)
	}
	if strings.Contains(w.Body.String(), "super-secret-llm-key") {
		t.Fatalf("ROPA response leaked LLM API key: %s", w.Body.String())
	}

	// RBAC and method guards.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/tenant/ropa", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d, want 403", w.Code)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/tenant/ropa", "", "admin", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", w.Code)
	}

	// Store errors stay sanitized.
	st.settingsErr = errors.New("db failed with secret dsn")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/tenant/ropa", "", "admin", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "secret dsn") {
		t.Fatalf("error response leaked details: %d %s", w.Code, w.Body.String())
	}
}
