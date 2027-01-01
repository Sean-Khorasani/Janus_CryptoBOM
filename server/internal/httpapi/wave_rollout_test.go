package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

type waveTestStore struct {
	store.Store
	plans      []store.WavePlan
	migrations []store.Migration
	audits     []store.AuditLog
}

func (m *waveTestStore) GetWavePlans(_ context.Context, _ string) ([]store.WavePlan, error) {
	return append([]store.WavePlan(nil), m.plans...), nil
}

func (m *waveTestStore) UpdateWavePlan(_ context.Context, plan *store.WavePlan) error {
	for i := range m.plans {
		if m.plans[i].PlanID == plan.PlanID {
			m.plans[i] = *plan
			return nil
		}
	}
	return nil
}

func (m *waveTestStore) Migrations(_ context.Context, _ string) ([]store.Migration, error) {
	return append([]store.Migration(nil), m.migrations...), nil
}

func (m *waveTestStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func (m *waveTestStore) plan(id string) store.WavePlan {
	for _, p := range m.plans {
		if p.PlanID == id {
			return p
		}
	}
	return store.WavePlan{}
}

func TestWaveRollbackHandlerWorkflowValidationAndAudit(t *testing.T) {
	st := &waveTestStore{plans: []store.WavePlan{
		{PlanID: "active-1", Name: "Active wave", Status: "active", WaveNumber: 1},
		{PlanID: "completed-1", Name: "Completed wave", Status: "completed", WaveNumber: 2},
		{PlanID: "planned-1", Name: "Planned wave", Status: "planned", WaveNumber: 3},
	}}
	api := &API{store: st}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := iamCtxRequest(method, path, body, "operator-1", "operator", "tenant-a")
		rec := httptest.NewRecorder()
		api.wavePlanByID(rec, req)
		return rec
	}

	if rec := do(http.MethodGet, "/api/waves/active-1/rollback", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET rollback = %d, want 405", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/waves/missing/rollback", `{}`); rec.Code != http.StatusNotFound {
		t.Fatalf("missing rollback = %d %s, want 404", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/waves/active-1/rollback", `not-json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid rollback JSON = %d %s, want 400", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/waves/planned-1/rollback", `{}`); rec.Code != http.StatusConflict {
		t.Fatalf("planned rollback = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/waves/active-1/rollback", `{"reason":"`+strings.Repeat("x", 501)+`"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("overlong rollback reason = %d %s, want 422", rec.Code, rec.Body.String())
	}
	// Extra path segments are rejected as not found.
	if rec := do(http.MethodPost, "/api/waves/active-1/extra/rollback", `{}`); rec.Code != http.StatusNotFound {
		t.Fatalf("nested rollback path = %d, want 404", rec.Code)
	}

	// Active wave rollback succeeds and records metadata + audit.
	rec := do(http.MethodPost, "/api/waves/active-1/rollback", `{"reason":"TLS handshake regressions"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("active rollback = %d %s", rec.Code, rec.Body.String())
	}
	var rolled store.WavePlan
	if err := json.Unmarshal(rec.Body.Bytes(), &rolled); err != nil {
		t.Fatal(err)
	}
	if rolled.Status != "rolled_back" || rolled.RolledBackBy != "operator-1" ||
		rolled.RollbackReason != "TLS handshake regressions" || rolled.RolledBackAt == nil ||
		rolled.CanaryDecision != "manual_rollback" {
		t.Fatalf("rollback response = %+v", rolled)
	}
	stored := st.plan("active-1")
	if stored.Status != "rolled_back" || stored.RolledBackBy != "operator-1" || stored.RollbackReason != "TLS handshake regressions" {
		t.Fatalf("stored rolled-back plan = %+v", stored)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "WAVE_PLAN_ROLLBACK" ||
		st.audits[0].Username != "operator-1" || !strings.Contains(st.audits[0].Details, "plan_id=active-1") ||
		!strings.Contains(st.audits[0].Details, "TLS handshake regressions") {
		t.Fatalf("rollback audits = %+v", st.audits)
	}

	// Rolling an already rolled-back wave conflicts; completed waves can be rolled back.
	if rec := do(http.MethodPost, "/api/waves/active-1/rollback", `{}`); rec.Code != http.StatusConflict {
		t.Fatalf("repeat rollback = %d %s, want 409", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/waves/completed-1/rollback", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("completed rollback (empty body) = %d %s", rec.Code, rec.Body.String())
	}
	if st.plan("completed-1").Status != "rolled_back" || st.plan("completed-1").RolledBackBy != "operator-1" {
		t.Fatalf("completed-1 after rollback = %+v", st.plan("completed-1"))
	}
	// Generic status PUT cannot short-circuit rollback metadata.
	if rec := do(http.MethodPut, "/api/waves/planned-1", `{"status":"rolled_back"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PUT status rolled_back = %d %s, want 422", rec.Code, rec.Body.String())
	}
}

func TestWaveCanaryEvaluatePromotionRollbackAndPending(t *testing.T) {
	now := time.Now().UTC()
	st := &waveTestStore{
		plans: []store.WavePlan{
			{PlanID: "promote-1", Name: "Promote wave", Status: "active", WaveNumber: 1, CanaryTargets: []string{"h1", "h2"}},
			{PlanID: "rollback-1", Name: "Rollback wave", Status: "active", WaveNumber: 2, CanaryTargets: []string{"h1", "h3"}},
			{PlanID: "dependent-1", Name: "Dependent wave", Status: "planned", WaveNumber: 3, DependsOn: []string{"rollback-1"}},
			{PlanID: "pending-1", Name: "Pending wave", Status: "active", WaveNumber: 4, CanaryTargets: []string{"h1", "h4"}},
			{PlanID: "planned-1", Name: "Planned wave", Status: "planned", WaveNumber: 5, CanaryTargets: []string{"h1"}},
			{PlanID: "no-canary", Name: "No canary wave", Status: "active", WaveNumber: 6},
		},
		migrations: []store.Migration{
			{CommandID: "c-h1", HostUUID: "h1", State: int32(pb.MigrationStateSucceeded), UpdatedAt: now},
			{CommandID: "c-h2", HostUUID: "h2", State: int32(pb.MigrationStateSucceeded), UpdatedAt: now},
			{CommandID: "c-h3", HostUUID: "h3", State: int32(pb.MigrationStateFailed), LastError: "reload failed", UpdatedAt: now},
			{CommandID: "c-h4", HostUUID: "h4", State: int32(pb.MigrationStateApplying), UpdatedAt: now},
		},
	}
	api := &API{store: st}
	post := func(path string) *httptest.ResponseRecorder {
		req := iamCtxRequest(http.MethodPost, path, "", "operator-1", "operator", "tenant-a")
		rec := httptest.NewRecorder()
		api.wavePlanByID(rec, req)
		return rec
	}

	if rec := post("/api/waves/no-canary/canary/evaluate"); rec.Code != http.StatusConflict {
		t.Fatalf("no-canary evaluate = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if rec := post("/api/waves/planned-1/canary/evaluate"); rec.Code != http.StatusConflict {
		t.Fatalf("planned evaluate = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if rec := post("/api/waves/missing/canary/evaluate"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing evaluate = %d %s, want 404", rec.Code, rec.Body.String())
	}
	req := iamCtxRequest(http.MethodGet, "/api/waves/promote-1/canary/evaluate", "", "operator-1", "operator", "tenant-a")
	rec := httptest.NewRecorder()
	api.wavePlanByID(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET evaluate = %d, want 405", rec.Code)
	}

	// Promotion.
	rec = post("/api/waves/promote-1/canary/evaluate")
	if rec.Code != http.StatusOK {
		t.Fatalf("promote evaluate = %d %s", rec.Code, rec.Body.String())
	}
	var ev struct {
		PlanID         string `json:"plan_id"`
		WaveStatus     string `json:"wave_status"`
		Decision       string `json:"decision"`
		SucceededCount int    `json:"succeeded_count"`
		FailedCount    int    `json:"failed_count"`
		PendingCount   int    `json:"pending_count"`
		Targets        []struct {
			HostUUID string `json:"host_uuid"`
			State    string `json:"state"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Decision != "promoted" || ev.WaveStatus != "completed" || ev.SucceededCount != 2 || ev.FailedCount != 0 || ev.PendingCount != 0 {
		t.Fatalf("promote evaluation = %+v", ev)
	}
	if st.plan("promote-1").Status != "completed" || st.plan("promote-1").CanaryDecision != "promoted" || st.plan("promote-1").CanaryEvaluatedAt == nil {
		t.Fatalf("stored promoted plan = %+v", st.plan("promote-1"))
	}
	if len(st.audits) != 1 || st.audits[0].Action != "WAVE_PLAN_CANARY_PROMOTE" ||
		!strings.Contains(st.audits[0].Details, "plan_id=promote-1") || !strings.Contains(st.audits[0].Details, "status=completed") {
		t.Fatalf("promote audits = %+v", st.audits)
	}

	// Pending: one succeeded, one applying, no audit.
	rec = post("/api/waves/pending-1/canary/evaluate")
	if rec.Code != http.StatusOK {
		t.Fatalf("pending evaluate = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Decision != "pending" || ev.WaveStatus != "active" || ev.SucceededCount != 1 || ev.PendingCount != 1 {
		t.Fatalf("pending evaluation = %+v", ev)
	}
	if st.plan("pending-1").Status != "active" || st.plan("pending-1").CanaryEvaluatedAt == nil || st.plan("pending-1").CanaryDecision != "" {
		t.Fatalf("stored pending plan = %+v", st.plan("pending-1"))
	}
	if len(st.audits) != 1 {
		t.Fatalf("pending evaluation must not audit: %+v", st.audits)
	}

	// Auto-rollback on failure; dependent wave cannot activate.
	rec = post("/api/waves/rollback-1/canary/evaluate")
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback evaluate = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Decision != "rolled_back" || ev.WaveStatus != "rolled_back" || ev.FailedCount != 1 || ev.SucceededCount != 1 {
		t.Fatalf("rollback evaluation = %+v", ev)
	}
	storedRollback := st.plan("rollback-1")
	if storedRollback.Status != "rolled_back" || storedRollback.CanaryDecision != "auto_rolled_back" ||
		storedRollback.RolledBackBy != "operator-1" || storedRollback.RolledBackAt == nil ||
		!strings.Contains(storedRollback.RollbackReason, "h3") {
		t.Fatalf("stored auto-rollback plan = %+v", storedRollback)
	}
	if len(st.audits) != 2 || st.audits[1].Action != "WAVE_PLAN_CANARY_ROLLBACK" ||
		!strings.Contains(st.audits[1].Details, "failed_targets=h3") || !strings.Contains(st.audits[1].Details, "plan_id=rollback-1") {
		t.Fatalf("rollback audits = %+v", st.audits)
	}
	activateDep := iamCtxRequest(http.MethodPut, "/api/waves/dependent-1", `{"status":"active"}`, "operator-1", "operator", "tenant-a")
	rec = httptest.NewRecorder()
	api.wavePlanByID(rec, activateDep)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "dependency") {
		t.Fatalf("activate dependent of rolled-back wave = %d %s, want 422 dependency block", rec.Code, rec.Body.String())
	}
}
