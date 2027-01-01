package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type policyScheduleMockStore struct {
	*memoryTenantPolicyStore
	scheduled map[string]store.TenantPolicyState
	applyDue  []store.TenantPolicyState
}

func (m *policyScheduleMockStore) GetTenantPolicyState(ctx context.Context, tenantID string) (*store.TenantPolicyState, error) {
	state, err := m.memoryTenantPolicyStore.GetTenantPolicyState(ctx, tenantID)
	if err != nil {
		state = &store.TenantPolicyState{TenantID: tenantID}
	}
	if pending, ok := m.scheduled[tenantID]; ok {
		state.ScheduledVersion = pending.ScheduledVersion
		state.ScheduledEffectiveAt = pending.ScheduledEffectiveAt
		state.ScheduledBy = pending.ScheduledBy
	}
	return state, nil
}

func (m *policyScheduleMockStore) SetTenantPolicySchedule(_ context.Context, tenantID, version string, effectiveAt time.Time, updatedBy string) error {
	if m.scheduled == nil {
		m.scheduled = map[string]store.TenantPolicyState{}
	}
	m.scheduled[tenantID] = store.TenantPolicyState{
		TenantID: tenantID, ScheduledVersion: version,
		ScheduledEffectiveAt: &effectiveAt, ScheduledBy: updatedBy,
	}
	return nil
}

func (m *policyScheduleMockStore) SetTenantPolicyState(ctx context.Context, tenantID, version, updatedBy string) error {
	delete(m.scheduled, tenantID)
	return m.memoryTenantPolicyStore.SetTenantPolicyState(ctx, tenantID, version, updatedBy)
}

func (m *policyScheduleMockStore) ApplyDueTenantPolicySchedules(_ context.Context, _ time.Time) ([]store.TenantPolicyState, error) {
	return append([]store.TenantPolicyState(nil), m.applyDue...), nil
}

func TestPolicyScheduleAPIValidationAndWorker(t *testing.T) {
	st := &policyScheduleMockStore{memoryTenantPolicyStore: newMemoryTenantPolicyStore()}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile()), wsHub: ws.New()}
	future := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	scheduleBody := `{"version":"nist-pqc-2026.1","effective_at":"` + future.Format(time.RFC3339) + `"}`

	w := httptest.NewRecorder()
	api.activePolicy(w, iamCtxRequest(http.MethodPost, "/api/policies/active", scheduleBody, "alice", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"scheduled"`) {
		t.Fatalf("schedule = %d %s", w.Code, w.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created["version"] != "nist-pqc-2026.1" || created["effective_at"] != future.Format(time.RFC3339) {
		t.Fatalf("schedule response = %+v", created)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "SCHEDULE_POLICY_PROFILE" || !strings.Contains(st.audits[0].Details, "version=nist-pqc-2026.1") {
		t.Fatalf("schedule audits = %+v", st.audits)
	}
	w = httptest.NewRecorder()
	api.policies(w, iamCtxRequest(http.MethodGet, "/api/policies", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"scheduled":{`) || !strings.Contains(w.Body.String(), `"version":"nist-pqc-2026.1"`) {
		t.Fatalf("policies with schedule = %d %s", w.Code, w.Body.String())
	}

	// Past and malformed effective_at and unknown profile rejected.
	for _, body := range []string{
		`{"version":"nist-pqc-2026.1","effective_at":"not-a-time"}`,
		`{"version":"nist-pqc-2026.1","effective_at":"` + time.Now().UTC().Add(-time.Minute).Format(time.RFC3339) + `"}`,
		`{"version":"missing-profile","effective_at":"` + future.Format(time.RFC3339) + `"}`,
	} {
		w = httptest.NewRecorder()
		api.activePolicy(w, iamCtxRequest(http.MethodPost, "/api/policies/active", body, "alice", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid schedule %q = %d %s", body, w.Code, w.Body.String())
		}
	}

	// Immediate activation clears any pending schedule.
	w = httptest.NewRecorder()
	api.activePolicy(w, iamCtxRequest(http.MethodPost, "/api/policies/active", `{"version":"nist-pqc-2026.1"}`, "alice", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Fatalf("immediate activate = %d %s", w.Code, w.Body.String())
	}
	if len(st.scheduled) != 0 {
		t.Fatalf("schedule not cleared after immediate activation: %+v", st.scheduled)
	}

	// Worker applies due schedules, audits and broadcasts.
	dueAt := time.Now().UTC().Truncate(time.Second)
	st.applyDue = []store.TenantPolicyState{{TenantID: "tenant-a", ActiveVersion: "cnsa-2.0", UpdatedBy: "alice", UpdatedAt: dueAt}}
	n, err := api.ApplyDuePolicySchedules(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("ApplyDuePolicySchedules = %d err=%v", n, err)
	}
	if len(st.audits) < 2 || st.audits[len(st.audits)-1].Action != "APPLY_POLICY_SCHEDULE" ||
		st.audits[len(st.audits)-1].TenantID != "tenant-a" ||
		!strings.Contains(st.audits[len(st.audits)-1].Details, "version=cnsa-2.0") {
		t.Fatalf("apply audit = %+v", st.audits)
	}
}
