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

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/waveplan"
)

type blastRadiusMockStore struct {
	store.Store
	plans       []store.WavePlan
	assets      []store.Asset
	metadata    []store.AssetMetadata
	findings    []store.Finding
	migrations  []store.Migration
	windows     []store.MitigationWindow
	settings    *store.TenantSettings
	settingsErr error
	policy      *store.MigrationApprovalPolicy
	policyErr   error
	lastTenant  string
}

func (m *blastRadiusMockStore) GetWavePlans(_ context.Context, tenantID string) ([]store.WavePlan, error) {
	m.lastTenant = tenantID
	return append([]store.WavePlan(nil), m.plans...), nil
}

func (m *blastRadiusMockStore) Assets(_ context.Context, tenantID string) ([]store.Asset, error) {
	m.lastTenant = tenantID
	return append([]store.Asset(nil), m.assets...), nil
}

func (m *blastRadiusMockStore) ListAssetMetadataForTenant(_ context.Context, _ string) ([]store.AssetMetadata, error) {
	return append([]store.AssetMetadata(nil), m.metadata...), nil
}

func (m *blastRadiusMockStore) Findings(_ context.Context, _ int, _ string) ([]store.Finding, error) {
	return append([]store.Finding(nil), m.findings...), nil
}

func (m *blastRadiusMockStore) Migrations(_ context.Context, _ string) ([]store.Migration, error) {
	return append([]store.Migration(nil), m.migrations...), nil
}

func (m *blastRadiusMockStore) ListMitigationWindows(_ context.Context, _ string, _, _ *time.Time) ([]store.MitigationWindow, error) {
	return append([]store.MitigationWindow(nil), m.windows...), nil
}

func (m *blastRadiusMockStore) GetTenantSettings(_ context.Context, tenantID string) (*store.TenantSettings, error) {
	if m.settingsErr != nil {
		return nil, m.settingsErr
	}
	if m.settings != nil {
		cp := *m.settings
		return &cp, nil
	}
	return store.DefaultTenantSettings(tenantID), nil
}

func (m *blastRadiusMockStore) GetMigrationApprovalPolicy(_ context.Context, _ string) (*store.MigrationApprovalPolicy, error) {
	if m.policyErr != nil {
		return nil, m.policyErr
	}
	if m.policy == nil {
		return nil, pgx.ErrNoRows
	}
	cp := *m.policy
	return &cp, nil
}

func newBlastRadiusMockStore() *blastRadiusMockStore {
	now := time.Now().UTC()
	return &blastRadiusMockStore{
		plans: []store.WavePlan{
			{PlanID: "wave-1", Name: "Wave 1 TLS", WaveNumber: 1, Status: waveplan.StatusActive, AssetIDs: []string{"h1", "h2"}, AlgorithmTargets: []string{"RSA"}},
			{PlanID: "wave-2", Name: "Wave 2 Apps", WaveNumber: 2, Status: waveplan.StatusPlanned, AssetIDs: []string{"h2"}, DependsOn: []string{"wave-1"}},
		},
		assets: []store.Asset{{HostUUID: "h1", Hostname: "web-1"}, {HostUUID: "h2", Hostname: "web-2"}},
		metadata: []store.AssetMetadata{
			{HostUUID: "h1", Owner: "alice", BusinessService: "Payments", Criticality: "critical", Tags: []string{"prod"}, LifecycleStatus: "active"},
			{HostUUID: "h2", Criticality: "high", LifecycleStatus: "active"},
		},
		findings: []store.Finding{
			{FindingID: "f1", HostUUID: "h1", Severity: int32(pb.RiskSeverityCritical), Algorithm: "RSA-2048", Status: "open"},
			{FindingID: "f2", HostUUID: "h2", Severity: int32(pb.RiskSeverityHigh), Algorithm: "RSA-3072", Status: "open"},
			{FindingID: "f3", HostUUID: "h2", Severity: int32(pb.RiskSeverityMedium), Algorithm: "MD5", Status: "open"},
		},
		migrations: []store.Migration{
			{CommandID: "cmd-1", HostUUID: "h1", TargetService: "nginx", State: int32(pb.MigrationStateApplying), ChangeTicket: "CHG-1", UpdatedAt: now},
		},
		windows: []store.MitigationWindow{
			{WindowID: "wb", Label: "Freeze", Kind: "blackout", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)},
			{WindowID: "wm", Label: "Window", Kind: "maintenance", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)},
		},
		settings: &store.TenantSettings{EnforceMaintenanceWindows: true, RequireChangeTicket: true},
		policy:   &store.MigrationApprovalPolicy{RequiredApprovals: 2},
	}
}

func TestMigrationBlastRadiusHandlerValidationAndScope(t *testing.T) {
	st := newBlastRadiusMockStore()
	api := &API{store: st}
	do := func(method, body string) *httptest.ResponseRecorder {
		req := iamCtxRequest(method, "/api/migrations/blast-radius", body, "op-a", "operator", "tenant-a")
		rec := httptest.NewRecorder()
		api.migrationBlastRadius(rec, req)
		return rec
	}

	if rec := do(http.MethodGet, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", rec.Code)
	}
	if rec := do(http.MethodPost, "not-json"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid JSON") {
		t.Fatalf("bad JSON = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, `{}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "at least one") {
		t.Fatalf("empty scope = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, `{"wave_plan_ids":["unknown-wave"]}`); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "wave plan not found") || !strings.Contains(rec.Body.String(), "unknown-wave") {
		t.Fatalf("unknown wave = %d %s", rec.Code, rec.Body.String())
	}
	tooMany := make([]string, waveplan.MaxBlastRadiusHosts+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("host-%d", i)
	}
	body, _ := json.Marshal(map[string]any{"host_uuids": tooMany})
	if rec := do(http.MethodPost, string(body)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "at most 500") {
		t.Fatalf("too many hosts = %d %s", rec.Code, rec.Body.String())
	}

	// Explicit host scope (including a missing host) resolves metadata,
	// findings, in-flight migrations, active windows and tenant policy.
	rec := do(http.MethodPost, `{"host_uuids":["h1","h-ghost"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("host scope preview = %d %s", rec.Code, rec.Body.String())
	}
	var preview waveplan.BlastRadiusPreview
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if st.lastTenant != "tenant-a" {
		t.Fatalf("store tenant = %q, want tenant-a", st.lastTenant)
	}
	if preview.Summary.HostCount != 1 || len(preview.Scope.ResolvedHostUUIDs) != 1 || preview.Scope.ResolvedHostUUIDs[0] != "h1" {
		t.Fatalf("resolved scope = %+v summary=%+v", preview.Scope, preview.Summary)
	}
	if len(preview.Scope.MissingHostUUIDs) != 1 || preview.Scope.MissingHostUUIDs[0] != "h-ghost" {
		t.Fatalf("missing hosts = %+v", preview.Scope.MissingHostUUIDs)
	}
	// No algorithm/wave filter: all open scoped findings on h1 (RSA-2048 only).
	if preview.Summary.OpenFindings != 1 || preview.Summary.CriticalFindings != 1 {
		t.Fatalf("finding summary = %+v", preview.Summary)
	}
	if preview.Summary.OpenMigrations != 1 || len(preview.OpenMigrations) != 1 || preview.OpenMigrations[0].ChangeTicket != "CHG-1" {
		t.Fatalf("migration scope = %+v", preview.OpenMigrations)
	}
	if preview.Summary.DependentWaves != 0 || preview.Summary.SelectedWaves != 0 {
		t.Fatalf("wave summary for host-only scope = %+v", preview.Summary)
	}
	if preview.Policy.RequiredApprovals != 2 || !preview.Policy.EnforceMaintenanceWindows || !preview.Policy.RequireChangeTicket {
		t.Fatalf("policy = %+v", preview.Policy)
	}
	if preview.Summary.ActiveBlackoutWindows != 1 || preview.Summary.ActiveMaintenanceWindows != 1 {
		t.Fatalf("windows summary = %+v", preview.Summary)
	}
	foundBlackoutWarning := false
	for _, w := range preview.Warnings {
		if strings.Contains(w, `active blackout window "Freeze"`) {
			foundBlackoutWarning = true
		}
	}
	if !foundBlackoutWarning {
		t.Fatalf("missing blackout warning in %+v", preview.Warnings)
	}
	if preview.RiskLevel == "" || preview.RiskScore <= 0 || len(preview.RiskFactors) == 0 {
		t.Fatalf("risk = %d/%s factors=%+v", preview.RiskScore, preview.RiskLevel, preview.RiskFactors)
	}
	// Default tenant settings apply when the tenant has no custom row (no
	// enforce/change ticket gates) and missing policy row yields zero approvals.
	st.settings = nil
	st.policy = nil
	rec = do(http.MethodPost, `{"wave_plan_ids":["wave-1"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("wave scope preview = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatalf("decode wave preview: %v", err)
	}
	if preview.Policy != (waveplan.BlastRadiusPolicy{}) {
		t.Fatalf("default policy = %+v", preview.Policy)
	}
	if preview.Summary.SelectedWaves != 1 || preview.Summary.DependentWaves != 1 ||
		len(preview.DependentWaves) != 1 || preview.DependentWaves[0].PlanID != "wave-2" || !preview.DependentWaves[0].Blocked {
		t.Fatalf("wave preview = selected=%d dependent=%+v", preview.Summary.SelectedWaves, preview.DependentWaves)
	}
	if len(preview.Hosts) != 2 || len(preview.Scope.EffectiveAlgorithms) != 1 || preview.Scope.EffectiveAlgorithms[0] != "RSA" {
		t.Fatalf("wave hosts/algorithms = %+v %+v", preview.Hosts, preview.Scope.EffectiveAlgorithms)
	}
	// Wave algorithm target RSA filters out the MD5 finding on h2.
	if preview.Summary.OpenFindings != 2 || preview.Summary.CriticalFindings != 1 || preview.Summary.HighFindings != 1 || preview.Summary.MediumFindings != 0 {
		t.Fatalf("wave finding summary = %+v", preview.Summary)
	}

	// Approval policy and settings lookup failures are sanitized 500s.
	st.policyErr = errors.New("policy db down secret")
	if rec := do(http.MethodPost, `{"host_uuids":["h1"]}`); rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("policy error = %d %s", rec.Code, rec.Body.String())
	}
	st.policyErr = nil
	st.settingsErr = errors.New("settings db down secret")
	if rec := do(http.MethodPost, `{"host_uuids":["h1"]}`); rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("settings error = %d %s", rec.Code, rec.Body.String())
	}
}
