package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

// Tenant-policy stubs for the narrow test-only stores that embed store.Store.
func (m *suggestionMockStore) GetTenantPolicyState(context.Context, string) (*store.TenantPolicyState, error) {
	return nil, pgx.ErrNoRows
}
func (m *suggestionMockStore) SetTenantPolicyState(context.Context, string, string, string) error {
	return nil
}
func (m *suggestionMockStore) ListTenantPolicyProfiles(context.Context, string) ([]store.TenantPolicyProfile, error) {
	return nil, nil
}
func (m *suggestionMockStore) GetTenantPolicyProfile(context.Context, string, string) (*store.TenantPolicyProfile, error) {
	return nil, pgx.ErrNoRows
}
func (m *suggestionMockStore) UpsertTenantPolicyProfile(context.Context, string, string, string, string) error {
	return nil
}
func (m *suggestionMockStore) DeleteTenantPolicyProfile(context.Context, string, string) error {
	return nil
}

func (m *bulkMockStore) GetTenantPolicyState(context.Context, string) (*store.TenantPolicyState, error) {
	return nil, pgx.ErrNoRows
}
func (m *bulkMockStore) SetTenantPolicyState(context.Context, string, string, string) error {
	return nil
}
func (m *bulkMockStore) ListTenantPolicyProfiles(context.Context, string) ([]store.TenantPolicyProfile, error) {
	return nil, nil
}
func (m *bulkMockStore) GetTenantPolicyProfile(context.Context, string, string) (*store.TenantPolicyProfile, error) {
	return nil, pgx.ErrNoRows
}
func (m *bulkMockStore) UpsertTenantPolicyProfile(context.Context, string, string, string, string) error {
	return nil
}
func (m *bulkMockStore) DeleteTenantPolicyProfile(context.Context, string, string) error { return nil }

type memoryTenantPolicyStore struct {
	handlerMockStore
	mu             sync.Mutex
	profiles       map[string]map[string]string
	active         map[string]string
	revisions      map[string][]store.TenantPolicyRevision
	nextRevisionID int64
	telemetry      []*pb.CbomTelemetryPayload
	audits         []store.AuditLog
}

func newMemoryTenantPolicyStore() *memoryTenantPolicyStore {
	return &memoryTenantPolicyStore{
		profiles:  map[string]map[string]string{},
		active:    map[string]string{},
		revisions: map[string][]store.TenantPolicyRevision{},
	}
}

func (m *memoryTenantPolicyStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func (m *memoryTenantPolicyStore) GetTenantPolicyState(_ context.Context, tenantID string) (*store.TenantPolicyState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.active[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return &store.TenantPolicyState{TenantID: tenantID, ActiveVersion: v}, nil
}

func (m *memoryTenantPolicyStore) SetTenantPolicyState(_ context.Context, tenantID, version, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active[tenantID] = version
	return nil
}

func (m *memoryTenantPolicyStore) ListTenantPolicyProfiles(_ context.Context, tenantID string) ([]store.TenantPolicyProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.TenantPolicyProfile{}
	for version, raw := range m.profiles[tenantID] {
		out = append(out, store.TenantPolicyProfile{TenantID: tenantID, Version: version, ProfileJSON: raw})
	}
	return out, nil
}

func (m *memoryTenantPolicyStore) GetTenantPolicyProfile(_ context.Context, tenantID, version string) (*store.TenantPolicyProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, ok := m.profiles[tenantID][version]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return &store.TenantPolicyProfile{TenantID: tenantID, Version: version, ProfileJSON: raw}, nil
}

func (m *memoryTenantPolicyStore) UpsertTenantPolicyProfile(_ context.Context, tenantID, version, profileJSON, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.profiles[tenantID] == nil {
		m.profiles[tenantID] = map[string]string{}
	}
	m.profiles[tenantID][version] = profileJSON
	return nil
}

func (m *memoryTenantPolicyStore) DeleteTenantPolicyProfile(_ context.Context, tenantID, version string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.profiles[tenantID], version)
	return nil
}

func (m *memoryTenantPolicyStore) SaveTenantPolicyProfileRevision(_ context.Context, tenantID, version, profileJSON, updatedBy, action string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.profiles[tenantID] == nil {
		m.profiles[tenantID] = map[string]string{}
	}
	m.profiles[tenantID][version] = profileJSON
	m.nextRevisionID++
	key := tenantID + "\x00" + version
	m.revisions[key] = append(m.revisions[key], store.TenantPolicyRevision{
		RevisionID:  m.nextRevisionID,
		TenantID:    tenantID,
		Version:     version,
		Action:      action,
		ProfileJSON: profileJSON,
		ChangedBy:   updatedBy,
		CreatedAt:   time.Now().UTC(),
	})
	return nil
}

func (m *memoryTenantPolicyStore) ListTenantPolicyRevisions(_ context.Context, tenantID, version string) ([]store.TenantPolicyRevision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	src := m.revisions[tenantID+"\x00"+version]
	out := make([]store.TenantPolicyRevision, 0, len(src))
	for i := len(src) - 1; i >= 0; i-- {
		out = append(out, src[i])
	}
	return out, nil
}

func (m *memoryTenantPolicyStore) GetTenantPolicyRevision(_ context.Context, tenantID, version string, revisionID int64) (*store.TenantPolicyRevision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rev := range m.revisions[tenantID+"\x00"+version] {
		if rev.RevisionID == revisionID {
			copyRev := rev
			return &copyRev, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *memoryTenantPolicyStore) LatestTelemetryForTenant(_ context.Context, _ string, limit int) ([]*pb.CbomTelemetryPayload, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit > 0 && len(m.telemetry) > limit {
		return m.telemetry[:limit], nil
	}
	return m.telemetry, nil
}

func TestTenantPolicyProfilesAndActivationAreIsolated(t *testing.T) {
	st := newMemoryTenantPolicyStore()
	engine := policy.NewEngine(policy.NIST2026Profile())
	engine.AddProfile(policy.Profile{Version: "global-extra", PreferredKEM: "ML-KEM-768", PreferredSignature: "ML-DSA-65", MinimumConfidence: 0.5})
	api := &API{store: st, engine: engine, wsHub: ws.New()}

	// Both tenants see built-in/global profiles but no tenant overrides.
	req := iamCtxRequest(http.MethodGet, "/api/policies", "", "a", "admin", "tenant-a")
	w := httptest.NewRecorder()
	api.policies(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "nist-pqc-2026.1") || !strings.Contains(w.Body.String(), "global-extra") {
		t.Fatalf("initial tenant-a policies: %d %s", w.Code, w.Body.String())
	}

	// Tenant A creates a tenant-scoped profile.
	req = iamCtxRequest(http.MethodPost, "/api/policies/create",
		`{"version":"tenant-a-custom","preferred_kem":"ML-KEM-1024","preferred_signature":"ML-DSA-87","minimum_confidence":0.7}`,
		"a", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.createPolicy(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create tenant-a policy: %d %s", w.Code, w.Body.String())
	}

	// Tenant B must not see or activate tenant A's profile.
	req = iamCtxRequest(http.MethodGet, "/api/policies", "", "b", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.policies(w, req)
	if strings.Contains(w.Body.String(), "tenant-a-custom") {
		t.Fatalf("tenant-b saw tenant-a profile: %s", w.Body.String())
	}
	req = iamCtxRequest(http.MethodPost, "/api/policies/active", `{"version":"tenant-a-custom"}`, "b", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.activePolicy(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("tenant-b activating tenant-a profile: got %d, want 400", w.Code)
	}

	// Tenant B imports the same version name with different settings.
	req = iamCtxRequest(http.MethodPost, "/api/policies/import",
		"version: tenant-a-custom\npreferred_kem: ML-KEM-512\npreferred_signature: ML-DSA-44\nminimum_confidence: 0.2\n",
		"b", "operator", "tenant-b")
	w = httptest.NewRecorder()
	api.importPolicy(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("import tenant-b policy: %d %s", w.Code, w.Body.String())
	}

	// Activating A's profile changes only A's active profile and evaluation profile.
	req = iamCtxRequest(http.MethodPost, "/api/policies/active", `{"version":"tenant-a-custom"}`, "a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.activePolicy(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"active":"tenant-a-custom"`) {
		t.Fatalf("activate tenant-a policy: %d %s", w.Code, w.Body.String())
	}
	pA := api.activeProfileForTenant(iamCtxRequest(http.MethodGet, "/api/policies", "", "a", "viewer", "tenant-a").Context())
	pB := api.activeProfileForTenant(iamCtxRequest(http.MethodGet, "/api/policies", "", "b", "viewer", "tenant-b").Context())
	if pA.Version != "tenant-a-custom" || pA.PreferredKEM != "ML-KEM-1024" {
		t.Fatalf("tenant-a effective profile = %+v", pA)
	}
	if pB.Version != "nist-pqc-2026.1" || pB.PreferredKEM == "ML-KEM-1024" {
		t.Fatalf("tenant-b profile changed after tenant-a activation: %+v", pB)
	}
	req = iamCtxRequest(http.MethodGet, "/api/policies", "", "b", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.policies(w, req)
	var listB struct {
		Active    string           `json:"active"`
		Available []policy.Profile `json:"available"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listB); err != nil {
		t.Fatal(err)
	}
	if listB.Active != "nist-pqc-2026.1" {
		t.Fatalf("tenant-b active = %q", listB.Active)
	}

	// Tenant B's same-named profile keeps B's imported settings; A's export keeps A's.
	req = iamCtxRequest(http.MethodGet, "/api/policies/tenant-a-custom/export", "", "b", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ML-KEM-512") || strings.Contains(w.Body.String(), "ML-KEM-1024") {
		t.Fatalf("tenant-b export: %d %s", w.Code, w.Body.String())
	}
	req = iamCtxRequest(http.MethodGet, "/api/policies/tenant-a-custom/export", "", "a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ML-KEM-1024") {
		t.Fatalf("tenant-a export: %d %s", w.Code, w.Body.String())
	}

	// Updating A's profile leaves B's version untouched.
	req = iamCtxRequest(http.MethodPut, "/api/policies/tenant-a-custom",
		`{"preferred_kem":"ML-KEM-768","preferred_signature":"ML-DSA-65","minimum_confidence":0.9}`, "a", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("update tenant-a policy: %d %s", w.Code, w.Body.String())
	}
	if pB2 := api.activeProfileForTenant(iamCtxRequest(http.MethodGet, "/api/policies", "", "b", "viewer", "tenant-b").Context()); pB2.Version != "nist-pqc-2026.1" {
		t.Fatalf("tenant-b profile changed after tenant-a update: %+v", pB2)
	}
	req = iamCtxRequest(http.MethodGet, "/api/policies/tenant-a-custom/export", "", "b", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if !strings.Contains(w.Body.String(), "0.2") {
		t.Fatalf("tenant-b profile overwritten by tenant-a update: %s", w.Body.String())
	}

	// Built-in profiles cannot be deleted; active tenant profiles cannot be deleted;
	// inactive tenant profiles can be deleted only by admin.
	req = iamCtxRequest(http.MethodDelete, "/api/policies/nist-pqc-2026.1", "", "a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("delete built-in: got %d, want 422", w.Code)
	}
	req = iamCtxRequest(http.MethodDelete, "/api/policies/tenant-a-custom", "", "a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("delete active tenant profile: got %d, want 422", w.Code)
	}
	req = iamCtxRequest(http.MethodDelete, "/api/policies/tenant-a-custom", "", "a", "operator", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("delete by operator: got %d, want 403", w.Code)
	}
	req = iamCtxRequest(http.MethodPost, "/api/policies/active", `{"version":"nist-pqc-2026.1"}`, "a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.activePolicy(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("reactivate built-in: %d %s", w.Code, w.Body.String())
	}
	req = iamCtxRequest(http.MethodDelete, "/api/policies/tenant-a-custom", "", "a", "admin", "tenant-a")
	w = httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("delete inactive tenant profile: %d %s", w.Code, w.Body.String())
	}
	if _, ok := api.tenantPolicyProfile(context.Background(), "tenant-a", "tenant-a-custom"); ok {
		t.Fatal("deleted tenant profile still resolves")
	}
	if _, ok := api.tenantPolicyProfile(context.Background(), "tenant-b", "tenant-a-custom"); !ok {
		t.Fatal("tenant-a delete removed tenant-b profile")
	}

	// All policy mutations were audited under the acting tenant.
	st.mu.Lock()
	defer st.mu.Unlock()
	seenA, seenB := false, false
	for _, al := range st.audits {
		if al.TenantID == "tenant-a" {
			seenA = true
		}
		if al.TenantID == "tenant-b" {
			seenB = true
		}
	}
	if !seenA || !seenB {
		t.Fatalf("expected tenant-scoped policy audit entries, got %+v", st.audits)
	}
}
