package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/readiness"
	"github.com/janus-cbom/janus/server/internal/store"
)

type readinessMockStore struct {
	handlerMockStore
	mu      sync.Mutex
	configs map[string]readiness.Config
	audits  []store.AuditLog
}

func (m *readinessMockStore) GetReadinessConfig(_ context.Context, tenantID string) (*readiness.Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cfg, ok := m.configs[tenantID]; ok {
		c := cfg
		c.TenantID = tenantID
		return &c, nil
	}
	c := readiness.DefaultConfig()
	c.TenantID = tenantID
	return &c, nil
}

func (m *readinessMockStore) UpdateReadinessConfig(_ context.Context, tenantID string, cfg *readiness.Config, updatedBy string) error {
	if err := readiness.Validate(*cfg); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.configs == nil {
		m.configs = map[string]readiness.Config{}
	}
	c := *cfg
	c.TenantID = tenantID
	c.UpdatedBy = updatedBy
	c.UpdatedAt = time.Now()
	m.configs[tenantID] = c
	*cfg = c
	return nil
}

func (m *readinessMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func TestReadinessConfigIsTenantScopedAndValidated(t *testing.T) {
	st := &readinessMockStore{}
	api := &API{store: st}

	// Defaults are returned when no tenant override exists.
	req := iamCtxRequest(http.MethodGet, "/api/readiness/config", "", "viewer", "viewer", "tenant-a")
	w := httptest.NewRecorder()
	api.readinessConfig(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("get default config: %d %s", w.Code, w.Body.String())
	}
	var got readiness.Config
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.FormulaVersion != readiness.FormulaVersion || got.CriticalPenalty != 18 || got.GracePeriodDays != 0 || got.TenantID != "tenant-a" {
		t.Fatalf("default readiness config = %+v", got)
	}

	// Operator updates tenant A only; empty formula_version is normalized.
	req = iamCtxRequest(http.MethodPut, "/api/readiness/config",
		`{"critical_penalty":25,"grace_period_days":14,"remediation_bonus_max":10}`, "op-a", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.readinessConfig(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("update tenant-a readiness config: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.CriticalPenalty != 25 || got.GracePeriodDays != 14 || got.RemediationBonusMax != 10 || got.FormulaVersion != readiness.FormulaVersion || got.UpdatedBy != "op-a" {
		t.Fatalf("saved config = %+v", got)
	}

	// Tenant B still sees canonical defaults.
	req = iamCtxRequest(http.MethodGet, "/api/readiness/config", "", "viewer-b", "viewer", "tenant-b")
	w = httptest.NewRecorder()
	api.readinessConfig(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("get tenant-b config: %d", w.Code)
	}
	var gotB readiness.Config
	if err := json.Unmarshal(w.Body.Bytes(), &gotB); err != nil {
		t.Fatal(err)
	}
	if gotB.CriticalPenalty != 18 || gotB.GracePeriodDays != 0 || gotB.TenantID != "tenant-b" {
		t.Fatalf("tenant-b inherited tenant-a config: %+v", gotB)
	}

	// Viewers cannot update.
	req = iamCtxRequest(http.MethodPut, "/api/readiness/config", `{"critical_penalty":1}`, "viewer-a", "viewer", "tenant-a")
	w = httptest.NewRecorder()
	api.readinessConfig(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer update: got %d, want 403", w.Code)
	}

	// Invalid weights/version are rejected with 400 and do not overwrite state.
	for _, body := range []string{
		`{"critical_penalty":-1}`,
		`{"critical_penalty":101}`,
		`{"grace_period_days":366}`,
		`{"formula_version":"unknown-v9"}`,
		`not-json`,
	} {
		req = iamCtxRequest(http.MethodPut, "/api/readiness/config", body, "op-a", "operator", "tenant-a")
		w = httptest.NewRecorder()
		api.readinessConfig(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid body %q: got %d, want 400 (%s)", body, w.Code, w.Body.String())
		}
	}
	req = iamCtxRequest(http.MethodGet, "/api/readiness/config", "", "viewer", "viewer", "tenant-a")
	w = httptest.NewRecorder()
	api.readinessConfig(w, req)
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got.CriticalPenalty != 25 || got.GracePeriodDays != 14 {
		t.Fatalf("invalid updates changed saved config: %+v", got)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.audits) != 1 || st.audits[0].Action != "UPDATE_READINESS_CONFIG" || st.audits[0].TenantID != "tenant-a" {
		t.Fatalf("readiness config audits = %+v", st.audits)
	}
}
