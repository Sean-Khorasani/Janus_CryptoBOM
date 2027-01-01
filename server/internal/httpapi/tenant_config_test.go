package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/store"
)

type tenantConfigMock struct {
	handlerMockStore
	fleet      map[string]store.FleetConfig
	retention  map[string]store.RetentionPolicy
	profiles   map[string]store.ConfigProfile
	mappings   []store.AgentProfileMapping
	assetOwner map[string]string
	purgedFor  string
	purgeErr   error
	audits     []*store.AuditLog
}

func (m *tenantConfigMock) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, al)
	return nil
}

func newTenantConfigMock() *tenantConfigMock {
	return &tenantConfigMock{
		fleet: map[string]store.FleetConfig{
			"acme": {ConfigID: "cfg:acme", TenantID: "acme", ExcludeDirs: "acme-only", MinKeySize: 3072, ScanSchedule: "hourly", LLMApiKey: "acme-key", LLMApiUrl: "https://acme.example"},
			"beta": {ConfigID: "cfg:beta", TenantID: "beta", ExcludeDirs: "beta-only", MinKeySize: 2048, ScanSchedule: "daily", LLMApiKey: "beta-key", LLMApiUrl: "https://beta.example"},
		},
		retention: map[string]store.RetentionPolicy{
			"acme": {PolicyKey: "ret:acme", TenantID: "acme", RetentionDays: 30, AutoPurge: true},
			"beta": {PolicyKey: "ret:beta", TenantID: "beta", RetentionDays: 365, AutoPurge: true},
		},
		profiles: map[string]store.ConfigProfile{
			"p-acme": {ProfileID: "p-acme", TenantID: "acme", Name: "acme-profile", LLMApiKey: "acme-profile-key"},
			"p-beta": {ProfileID: "p-beta", TenantID: "beta", Name: "beta-profile"},
		},
		assetOwner: map[string]string{"host-acme": "acme", "host-beta": "beta"},
	}
}

func (m *tenantConfigMock) GetFleetConfigForTenant(_ context.Context, tenantID string) (*store.FleetConfig, error) {
	fc := m.fleet[tenantID]
	return &fc, nil
}

func (m *tenantConfigMock) UpdateFleetConfigForTenant(_ context.Context, tenantID string, fc *store.FleetConfig) error {
	fc.TenantID = tenantID
	m.fleet[tenantID] = *fc
	return nil
}

func (m *tenantConfigMock) GetRetentionPolicyForTenant(_ context.Context, tenantID string) (*store.RetentionPolicy, error) {
	rp := m.retention[tenantID]
	return &rp, nil
}

func (m *tenantConfigMock) UpdateRetentionPolicyForTenant(_ context.Context, tenantID string, rp *store.RetentionPolicy) error {
	rp.TenantID = tenantID
	m.retention[tenantID] = *rp
	return nil
}

func (m *tenantConfigMock) PurgeOldTelemetryForTenant(_ context.Context, tenantID string, _ int) (int64, error) {
	m.purgedFor = tenantID
	if m.purgeErr != nil {
		return 0, m.purgeErr
	}
	return 3, nil
}

func (m *tenantConfigMock) GetConfigProfilesForTenant(_ context.Context, tenantID string) ([]store.ConfigProfile, error) {
	out := []store.ConfigProfile{}
	for _, p := range m.profiles {
		if p.TenantID == tenantID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *tenantConfigMock) CreateConfigProfileForTenant(_ context.Context, tenantID string, cp *store.ConfigProfile) error {
	if old, ok := m.profiles[cp.ProfileID]; ok && old.TenantID != tenantID {
		return pgx.ErrNoRows
	}
	if cp.ProfileID == "" {
		cp.ProfileID = "new-profile"
	}
	cp.TenantID = tenantID
	m.profiles[cp.ProfileID] = *cp
	return nil
}

func (m *tenantConfigMock) DeleteConfigProfileForTenant(_ context.Context, tenantID, profileID string) error {
	if p, ok := m.profiles[profileID]; ok && p.TenantID == tenantID {
		delete(m.profiles, profileID)
	}
	return nil
}

func (m *tenantConfigMock) GetAgentProfileMappingsForTenant(_ context.Context, tenantID string) ([]store.AgentProfileMapping, error) {
	out := []store.AgentProfileMapping{}
	for _, mp := range m.mappings {
		if m.assetOwner[mp.HostUUID] == tenantID {
			out = append(out, mp)
		}
	}
	return out, nil
}

func (m *tenantConfigMock) MapAgentToProfileForTenant(_ context.Context, tenantID, hostUUID, profileID string) error {
	if m.assetOwner[hostUUID] != tenantID {
		return pgx.ErrNoRows
	}
	if profileID != "" {
		if p, ok := m.profiles[profileID]; !ok || p.TenantID != tenantID {
			return pgx.ErrNoRows
		}
	}
	m.mappings = append(m.mappings, store.AgentProfileMapping{HostUUID: hostUUID, ProfileID: profileID})
	return nil
}

func (m *tenantConfigMock) AssetTenant(_ context.Context, hostUUID string) (string, error) {
	if owner, ok := m.assetOwner[hostUUID]; ok {
		return owner, nil
	}
	return "", pgx.ErrNoRows
}

func (m *tenantConfigMock) GetConfigForAgent(_ context.Context, hostUUID string) (*store.FleetConfig, error) {
	owner := m.assetOwner[hostUUID]
	fc := m.fleet[owner]
	return &fc, nil
}

func (m *tenantConfigMock) GetCertHealth(_ context.Context) (*store.CertHealth, error) {
	return &store.CertHealth{}, nil
}
func (m *tenantConfigMock) GetCertHealthForTenant(_ context.Context, _ string) (*store.CertHealth, error) {
	return &store.CertHealth{}, nil
}
func (m *tenantConfigMock) ListFindingAssignments(_ context.Context) ([]store.FindingAssignment, error) {
	return nil, nil
}

func TestFleetConfigIsTenantScoped(t *testing.T) {
	m := newTenantConfigMock()
	api := newTestAPI(&handlerMockStore{})
	api.store = m

	rr := httptest.NewRecorder()
	api.fleetConfig(rr, httptest.NewRequest(http.MethodGet, "/api/fleet/config", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "acme-only") || strings.Contains(rr.Body.String(), "beta-only") {
		t.Fatalf("GET acme fleet config status=%d body=%s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "acme-key") {
		t.Fatalf("GET leaked LLM key: %s", rr.Body.String())
	}

	// Cross-tenant host_uuid lookup is rejected.
	rr = httptest.NewRecorder()
	api.fleetConfig(rr, httptest.NewRequest(http.MethodGet, "/api/fleet/config?host_uuid=host-beta", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant agent config status = %d, want 404", rr.Code)
	}

	// Update acme only; beta remains unchanged.
	body := `{"exclude_dirs":"new-acme","min_key_size":4096,"scan_schedule":"weekly","llm_api_url":"https://new.example"}`
	rr = httptest.NewRecorder()
	api.fleetConfig(rr, httptest.NewRequest(http.MethodPost, "/api/fleet/config", strings.NewReader(body)).WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusOK {
		t.Fatalf("POST fleet config status = %d: %s", rr.Code, rr.Body.String())
	}
	if m.fleet["acme"].ExcludeDirs != "new-acme" || m.fleet["acme"].MinKeySize != 4096 {
		t.Fatalf("acme not updated: %+v", m.fleet["acme"])
	}
	if m.fleet["beta"].ExcludeDirs != "beta-only" || m.fleet["beta"].MinKeySize != 2048 {
		t.Fatalf("beta affected by acme update: %+v", m.fleet["beta"])
	}
}

func TestRetentionPurgeBlockedByLegalHold(t *testing.T) {
	m := newTenantConfigMock()
	m.purgeErr = store.ErrTenantLegalHold
	api := &API{store: m, revoked: newRevocationCache()}
	rr := httptest.NewRecorder()
	api.retention(rr, httptest.NewRequest(http.MethodPost, "/api/retention",
		strings.NewReader(`{"retention_days":7,"auto_purge":true,"trigger_purge":true}`)).
		WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "legal hold") {
		t.Fatalf("legal hold retention purge: got %d, want 409 legal hold (%s)", rr.Code, rr.Body.String())
	}
}

func TestRetentionPolicyIsTenantScoped(t *testing.T) {
	m := newTenantConfigMock()
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	rr := httptest.NewRecorder()
	api.retention(rr, httptest.NewRequest(http.MethodGet, "/api/retention", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	var rp store.RetentionPolicy
	if err := json.Unmarshal(rr.Body.Bytes(), &rp); err != nil || rr.Code != http.StatusOK || rp.RetentionDays != 30 {
		t.Fatalf("GET retention status=%d body=%s err=%v", rr.Code, rr.Body.String(), err)
	}
	body := `{"retention_days":7,"auto_purge":true,"trigger_purge":true}`
	rr = httptest.NewRecorder()
	api.retention(rr, httptest.NewRequest(http.MethodPost, "/api/retention", strings.NewReader(body)).WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"purged_records":3`) {
		t.Fatalf("POST retention status=%d body=%s", rr.Code, rr.Body.String())
	}
	if m.retention["acme"].RetentionDays != 7 || m.retention["beta"].RetentionDays != 365 {
		t.Fatalf("retention cross-tenant mutation: acme=%+v beta=%+v", m.retention["acme"], m.retention["beta"])
	}
	if m.purgedFor != "acme" {
		t.Fatalf("purge ran for tenant %q, want acme", m.purgedFor)
	}
}

func TestFleetProfilesAndMappingsAreTenantScoped(t *testing.T) {
	m := newTenantConfigMock()
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	rr := httptest.NewRecorder()
	api.fleetProfiles(rr, httptest.NewRequest(http.MethodGet, "/api/fleet/profiles", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "p-acme") || strings.Contains(rr.Body.String(), "p-beta") || strings.Contains(rr.Body.String(), "acme-profile-key") {
		t.Fatalf("profiles list leaked: %s", rr.Body.String())
	}
	// Cross-tenant profile overwrite by guessed ID must fail (404).
	body := `{"profile_id":"p-beta","name":"hijack"}`
	rr = httptest.NewRecorder()
	api.fleetProfiles(rr, httptest.NewRequest(http.MethodPost, "/api/fleet/profiles", strings.NewReader(body)).WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant profile overwrite status = %d, want 404", rr.Code)
	}
	if m.profiles["p-beta"].Name != "beta-profile" {
		t.Fatalf("beta profile mutated: %+v", m.profiles["p-beta"])
	}
	// Mapping to another tenant's host/profile is rejected.
	rr = httptest.NewRecorder()
	api.fleetProfileMapping(rr, httptest.NewRequest(http.MethodPost, "/api/fleet/profiles/mapping", strings.NewReader(`{"host_uuid":"host-beta","profile_id":"p-acme"}`)).WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant mapping status = %d, want 404", rr.Code)
	}
	// Own-tenant mapping succeeds.
	rr = httptest.NewRecorder()
	api.fleetProfileMapping(rr, httptest.NewRequest(http.MethodPost, "/api/fleet/profiles/mapping", strings.NewReader(`{"host_uuid":"host-acme","profile_id":"p-acme"}`)).WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusOK {
		t.Fatalf("own-tenant mapping status = %d: %s", rr.Code, rr.Body.String())
	}
}
