package waveplan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

// mockStore implements the subset of store.Store needed for waveplan tests.
type mockStore struct {
	plans      []store.WavePlan
	migrations []store.Migration
}

func (m *mockStore) CreateWavePlan(_ context.Context, plan *store.WavePlan) error {
	m.plans = append(m.plans, *plan)
	return nil
}

func (m *mockStore) GetWavePlans(_ context.Context, _ string) ([]store.WavePlan, error) {
	return m.plans, nil
}

func (m *mockStore) UpdateWavePlan(_ context.Context, plan *store.WavePlan) error {
	for i := range m.plans {
		if m.plans[i].PlanID == plan.PlanID {
			m.plans[i] = *plan
			return nil
		}
	}
	return nil
}

func (m *mockStore) DeleteWavePlan(_ context.Context, planID string) error {
	for i := range m.plans {
		if m.plans[i].PlanID == planID {
			m.plans = append(m.plans[:i], m.plans[i+1:]...)
			return nil
		}
	}
	return nil
}

// storeMock wraps mockStore to satisfy the full store.Store interface
// via embedding a nil pointer and only implementing needed methods.
type storeMock struct {
	store.Store // embed nil — panics if any unimplemented method is called
	mock        *mockStore
}

func (s *storeMock) CreateWavePlan(ctx context.Context, plan *store.WavePlan) error {
	return s.mock.CreateWavePlan(ctx, plan)
}
func (s *storeMock) GetWavePlans(ctx context.Context, tenantID string) ([]store.WavePlan, error) {
	return s.mock.GetWavePlans(ctx, tenantID)
}
func (s *storeMock) UpdateWavePlan(ctx context.Context, plan *store.WavePlan) error {
	return s.mock.UpdateWavePlan(ctx, plan)
}
func (s *storeMock) DeleteWavePlan(ctx context.Context, planID string) error {
	return s.mock.DeleteWavePlan(ctx, planID)
}
func (s *storeMock) Migrations(_ context.Context, _ string) ([]store.Migration, error) {
	return s.mock.migrations, nil
}

func newTestPlanner() (*Planner, *mockStore) {
	m := &mockStore{}
	return New(&storeMock{mock: m}, ""), m
}

func TestCreate_ValidPlan(t *testing.T) {
	p, m := newTestPlanner()
	plan := &store.WavePlan{
		Name:       "Wave 1 — Internet-facing TLS",
		WaveNumber: 1,
		AssetIDs:   []string{"host-1", "host-2"},
	}
	if err := p.Create(context.Background(), plan, "admin"); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if len(m.plans) != 1 {
		t.Errorf("expected 1 plan, got %d", len(m.plans))
	}
	if m.plans[0].PlanID == "" {
		t.Error("plan_id should be set by Create")
	}
	if m.plans[0].Status != StatusPlanned {
		t.Errorf("expected status=planned, got %s", m.plans[0].Status)
	}
}

// WP-020: a tenant-scoped planner stamps its tenant onto created plans.
func TestCreate_StampsTenant(t *testing.T) {
	m := &mockStore{}
	p := New(&storeMock{mock: m}, "acme")
	plan := &store.WavePlan{Name: "Wave 1", WaveNumber: 1}
	if err := p.Create(context.Background(), plan, "operator"); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if len(m.plans) != 1 || m.plans[0].TenantID != "acme" {
		t.Fatalf("expected created plan in tenant 'acme', got %+v", m.plans)
	}
	if plan.TenantID != "acme" {
		t.Errorf("planner should stamp tenant on the passed plan, got %q", plan.TenantID)
	}
}

func TestCreate_MissingName(t *testing.T) {
	p, _ := newTestPlanner()
	plan := &store.WavePlan{WaveNumber: 1}
	if err := p.Create(context.Background(), plan, "admin"); err == nil {
		t.Error("expected error for missing name")
	}
}

func TestCreate_InvalidWaveNumber(t *testing.T) {
	p, _ := newTestPlanner()
	plan := &store.WavePlan{Name: "Test", WaveNumber: 0}
	if err := p.Create(context.Background(), plan, "admin"); err == nil {
		t.Error("expected error for wave_number < 1")
	}
}

func TestCreate_TargetBeforeStart(t *testing.T) {
	p, _ := newTestPlanner()
	start := time.Now().Add(30 * 24 * time.Hour)
	target := time.Now().Add(10 * 24 * time.Hour)
	plan := &store.WavePlan{Name: "Test", WaveNumber: 1, StartDate: &start, TargetDate: &target}
	if err := p.Create(context.Background(), plan, "admin"); err == nil {
		t.Error("expected error when target_date < start_date")
	}
}

func TestUpdateStatus_ValidTransitions(t *testing.T) {
	transitions := []struct{ from, to string }{
		{StatusPlanned, StatusActive},
		{StatusActive, StatusCompleted},
		{StatusActive, StatusCancelled},
		{StatusPlanned, StatusCancelled},
	}
	for _, tr := range transitions {
		t.Run(tr.from+"->"+tr.to, func(t *testing.T) {
			p, m := newTestPlanner()
			m.plans = []store.WavePlan{{PlanID: "p1", Name: "T", Status: tr.from, WaveNumber: 1}}
			if err := p.UpdateStatus(context.Background(), "p1", tr.to); err != nil {
				t.Errorf("expected valid transition %s->%s, got error: %v", tr.from, tr.to, err)
			}
		})
	}
}

func TestUpdateStatus_InvalidTransitions(t *testing.T) {
	invalid := []struct{ from, to string }{
		{StatusCompleted, StatusActive},
		{StatusCancelled, StatusPlanned},
		{StatusCompleted, StatusPlanned},
		{StatusPlanned, StatusCompleted},
	}
	for _, tr := range invalid {
		t.Run(tr.from+"->"+tr.to, func(t *testing.T) {
			p, m := newTestPlanner()
			m.plans = []store.WavePlan{{PlanID: "p1", Name: "T", Status: tr.from, WaveNumber: 1}}
			if err := p.UpdateStatus(context.Background(), "p1", tr.to); err == nil {
				t.Errorf("expected error for invalid transition %s->%s", tr.from, tr.to)
			}
		})
	}
}

func TestDelete_PlannedAllowed(t *testing.T) {
	p, m := newTestPlanner()
	m.plans = []store.WavePlan{{PlanID: "p1", Name: "T", Status: StatusPlanned, WaveNumber: 1}}
	if err := p.Delete(context.Background(), "p1"); err != nil {
		t.Errorf("delete of planned wave should succeed: %v", err)
	}
	if len(m.plans) != 0 {
		t.Error("plan should be removed")
	}
}

func TestDelete_ActiveBlocked(t *testing.T) {
	p, m := newTestPlanner()
	m.plans = []store.WavePlan{{PlanID: "p1", Name: "T", Status: StatusActive, WaveNumber: 1}}
	if err := p.Delete(context.Background(), "p1"); err == nil {
		t.Error("expected error when deleting active wave plan")
	}
}

func TestReadinessChecklist_NonEmpty(t *testing.T) {
	items := ReadinessChecklist()
	if len(items) == 0 {
		t.Error("ReadinessChecklist should return non-empty list")
	}
}

func TestWavePlanValidatesApprovalPolicy(t *testing.T) {
	valid := []string{"auto", "operator", "admin", ""}
	for _, policy := range valid {
		t.Run("valid:"+policy, func(t *testing.T) {
			p, _ := newTestPlanner()
			plan := &store.WavePlan{Name: "Test Wave", WaveNumber: 1, ApprovalPolicy: policy}
			if err := p.Create(context.Background(), plan, "admin"); err != nil {
				t.Errorf("expected approval_policy %q to be valid, got error: %v", policy, err)
			}
		})
	}

	invalid := []string{"superadmin", "root", "ADMIN", "Operator"}
	for _, policy := range invalid {
		t.Run("invalid:"+policy, func(t *testing.T) {
			p, _ := newTestPlanner()
			plan := &store.WavePlan{Name: "Test Wave", WaveNumber: 1, ApprovalPolicy: policy}
			if err := p.Create(context.Background(), plan, "admin"); err == nil {
				t.Errorf("expected approval_policy %q to be rejected, but Create succeeded", policy)
			}
		})
	}
}

func TestWavePlanCanaryTargetsAllowed(t *testing.T) {
	p, m := newTestPlanner()
	plan := &store.WavePlan{
		Name:          "Wave with Canaries",
		WaveNumber:    1,
		CanaryTargets: []string{"host-uuid-1", "host-uuid-2"},
	}
	if err := p.Create(context.Background(), plan, "admin"); err != nil {
		t.Fatalf("Create with canary_targets failed: %v", err)
	}
	if len(m.plans) != 1 {
		t.Fatalf("expected 1 plan, got %d", len(m.plans))
	}
	if len(m.plans[0].CanaryTargets) != 2 {
		t.Errorf("expected 2 canary_targets, got %d", len(m.plans[0].CanaryTargets))
	}
}

func TestSuggestCanaryCohort(t *testing.T) {
	p, _ := newTestPlanner()
	// Ten hosts, intentionally unsorted with a duplicate, to prove deterministic dedup+sort.
	ten := &store.WavePlan{
		Name: "w", WaveNumber: 1,
		AssetIDs: []string{"h09", "h01", "h05", "h02", "h08", "h03", "h10", "h04", "h07", "h06", "h01"},
	}

	cases := []struct {
		percent int
		wantN   int
		wantTop string // smallest host id, always first in the cohort
	}{
		{10, 1, "h01"},   // ceil(9.x→ unique 10 *10% =1)
		{25, 3, "h01"},   // ceil(2.5) = 3
		{50, 5, "h01"},   // 10*50% = 5
		{100, 10, "h01"}, // whole fleet (deduped to 10)
	}
	for _, c := range cases {
		got, err := p.SuggestCanaryCohort(ten, c.percent)
		if err != nil {
			t.Fatalf("percent=%d: %v", c.percent, err)
		}
		if len(got) != c.wantN {
			t.Errorf("percent=%d: cohort size = %d, want %d (%v)", c.percent, len(got), c.wantN, got)
		}
		if got[0] != c.wantTop {
			t.Errorf("percent=%d: first = %q, want %q", c.percent, got[0], c.wantTop)
		}
	}

	// Determinism: identical inputs yield identical cohorts.
	a, _ := p.SuggestCanaryCohort(ten, 30)
	b, _ := p.SuggestCanaryCohort(ten, 30)
	if len(a) != len(b) {
		t.Fatal("cohort selection is not deterministic")
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("cohort selection is not deterministic: %v vs %v", a, b)
		}
	}

	// A single-asset wave always yields exactly one canary, even at 1%.
	one := &store.WavePlan{Name: "w", WaveNumber: 1, AssetIDs: []string{"only"}}
	if got, err := p.SuggestCanaryCohort(one, 1); err != nil || len(got) != 1 || got[0] != "only" {
		t.Fatalf("single-asset wave: got %v err %v, want [only]", got, err)
	}
}

func TestSuggestCanaryCohortErrors(t *testing.T) {
	p, _ := newTestPlanner()
	withAssets := &store.WavePlan{AssetIDs: []string{"h1"}}
	for _, bad := range []int{0, -5, 101, 1000} {
		if _, err := p.SuggestCanaryCohort(withAssets, bad); err == nil {
			t.Errorf("percent=%d should be rejected", bad)
		}
	}
	// No assets → error (nothing to select).
	if _, err := p.SuggestCanaryCohort(&store.WavePlan{}, 10); err == nil {
		t.Error("empty wave should be rejected")
	}
	// Nil plan → error, not panic.
	if _, err := p.SuggestCanaryCohort(nil, 10); err == nil {
		t.Error("nil plan should be rejected")
	}
}

func TestWavePlanDefaultApprovalPolicy(t *testing.T) {
	p, m := newTestPlanner()
	// Empty approval_policy (the zero value) must be accepted — it is optional.
	plan := &store.WavePlan{Name: "Test Wave", WaveNumber: 1}
	if err := p.Create(context.Background(), plan, "admin"); err != nil {
		t.Fatalf("expected empty approval_policy to pass validation, got: %v", err)
	}
	if m.plans[0].ApprovalPolicy != "" {
		t.Errorf("expected approval_policy to remain empty, got %q", m.plans[0].ApprovalPolicy)
	}
}

func TestWavePlanBudgetValidation(t *testing.T) {
	// Negative budget_hours must be rejected.
	t.Run("negative budget_hours rejected", func(t *testing.T) {
		p, _ := newTestPlanner()
		plan := &store.WavePlan{Name: "Test Wave", WaveNumber: 1, BudgetHours: -1.0}
		if err := p.Create(context.Background(), plan, "admin"); err == nil {
			t.Error("expected error for negative budget_hours")
		}
	})
	// Negative actual_hours must be rejected.
	t.Run("negative actual_hours rejected", func(t *testing.T) {
		p, _ := newTestPlanner()
		plan := &store.WavePlan{Name: "Test Wave", WaveNumber: 1, ActualHours: -0.5}
		if err := p.Create(context.Background(), plan, "admin"); err == nil {
			t.Error("expected error for negative actual_hours")
		}
	})
	// Zero must pass.
	t.Run("zero budget and actual pass", func(t *testing.T) {
		p, _ := newTestPlanner()
		plan := &store.WavePlan{Name: "Test Wave", WaveNumber: 1, BudgetHours: 0, ActualHours: 0}
		if err := p.Create(context.Background(), plan, "admin"); err != nil {
			t.Errorf("expected zero budget/actual to pass, got: %v", err)
		}
	})
	// Positive values must pass.
	t.Run("positive budget and actual pass", func(t *testing.T) {
		p, _ := newTestPlanner()
		plan := &store.WavePlan{Name: "Test Wave", WaveNumber: 1, BudgetHours: 40.0, ActualHours: 12.5}
		if err := p.Create(context.Background(), plan, "admin"); err != nil {
			t.Errorf("expected positive budget/actual to pass, got: %v", err)
		}
	})
}

func TestWavePlanActualHoursCanExceedBudget(t *testing.T) {
	// actual_hours > budget_hours is valid — it's a tracking field, not a cap.
	p, m := newTestPlanner()
	plan := &store.WavePlan{
		Name:        "Over-budget wave",
		WaveNumber:  2,
		BudgetHours: 20.0,
		ActualHours: 35.0,
	}
	if err := p.Create(context.Background(), plan, "admin"); err != nil {
		t.Fatalf("actual_hours > budget_hours should be allowed, got: %v", err)
	}
	if m.plans[0].ActualHours != 35.0 {
		t.Errorf("expected actual_hours=35.0, got %f", m.plans[0].ActualHours)
	}
	if m.plans[0].BudgetHours != 20.0 {
		t.Errorf("expected budget_hours=20.0, got %f", m.plans[0].BudgetHours)
	}
}

func TestRollback_TransitionsMetadataAndErrors(t *testing.T) {
	for _, from := range []string{StatusActive, StatusCompleted} {
		p, m := newTestPlanner()
		m.plans = []store.WavePlan{{PlanID: "p1", Name: "T", Status: from, WaveNumber: 1}}
		rolled, err := p.Rollback(context.Background(), "p1", "operator-1", "  certificate errors  ")
		if err != nil {
			t.Fatalf("rollback from %s failed: %v", from, err)
		}
		if rolled.Status != StatusRolledBack || rolled.RolledBackBy != "operator-1" ||
			rolled.RollbackReason != "certificate errors" || rolled.RolledBackAt == nil ||
			rolled.CanaryDecision != CanaryDecisionManualRollback || rolled.CanaryEvaluatedAt == nil {
			t.Fatalf("rollback from %s result = %+v", from, rolled)
		}
		if m.plans[0].Status != StatusRolledBack || m.plans[0].RolledBackBy != "operator-1" || m.plans[0].RollbackReason != "certificate errors" {
			t.Fatalf("stored rolled-back plan from %s = %+v", from, m.plans[0])
		}
	}
	for _, from := range []string{StatusPlanned, StatusCancelled, StatusRolledBack} {
		p, m := newTestPlanner()
		m.plans = []store.WavePlan{{PlanID: "p1", Name: "T", Status: from, WaveNumber: 1}}
		if _, err := p.Rollback(context.Background(), "p1", "operator-1", ""); err == nil {
			t.Fatalf("rollback from %s must fail", from)
		}
	}
	p, m := newTestPlanner()
	m.plans = []store.WavePlan{{PlanID: "p1", Name: "T", Status: StatusActive, WaveNumber: 1}}
	if _, err := p.Rollback(context.Background(), "missing", "operator-1", ""); !errors.Is(err, ErrPlanNotFound) {
		t.Fatalf("missing plan rollback err = %v, want ErrPlanNotFound", err)
	}
	if _, err := p.Rollback(context.Background(), "p1", "operator-1", strings.Repeat("r", 501)); err == nil {
		t.Fatal("overlong reason must fail")
	}
	if _, err := p.Rollback(context.Background(), "p1", "operator-1", "line1\nline2"); err == nil {
		t.Fatal("multiline reason must fail")
	}
	// Direct status update cannot fake a rollback, and rolled-back plans cannot be deleted.
	if err := p.UpdateStatus(context.Background(), "p1", StatusRolledBack); err == nil {
		t.Fatal("UpdateStatus to rolled_back must be rejected; use Rollback")
	}
	m.plans[0].Status = StatusRolledBack
	if err := p.Delete(context.Background(), "p1"); err == nil {
		t.Fatal("rolled_back plan must not be deletable")
	}
	if err := p.Delete(context.Background(), "missing"); !errors.Is(err, ErrPlanNotFound) {
		t.Fatalf("delete missing plan err = %v, want ErrPlanNotFound", err)
	}
}

func TestEvaluateCanary_Promote(t *testing.T) {
	p, m := newTestPlanner()
	now := time.Now().UTC()
	m.plans = []store.WavePlan{{
		PlanID: "p1", Name: "Canary wave", Status: StatusActive, WaveNumber: 1,
		AssetIDs: []string{"h1", "h2"}, CanaryTargets: []string{"h2", "h1", "h1", ""},
	}}
	m.migrations = []store.Migration{
		// Older failure for h1 must be ignored in favor of the newer success.
		{CommandID: "c-old", HostUUID: "h1", State: int32(pb.MigrationStateFailed), IssuedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour)},
		{CommandID: "c-h1", HostUUID: "h1", State: int32(pb.MigrationStateSucceeded), IssuedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour)},
		{CommandID: "c-h2", HostUUID: "h2", State: int32(pb.MigrationStateSucceeded), IssuedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-30 * time.Minute)},
		// Dry-run failures and unrelated hosts are ignored.
		{CommandID: "c-dry", HostUUID: "h2", DryRun: true, State: int32(pb.MigrationStateFailed), UpdatedAt: now},
		{CommandID: "c-other", HostUUID: "h9", State: int32(pb.MigrationStateFailed), UpdatedAt: now},
	}
	ev, err := p.EvaluateCanary(context.Background(), "p1", "operator-1")
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if ev.Decision != "promoted" || ev.WaveStatus != StatusCompleted || ev.CanaryTargetCount != 2 ||
		ev.SucceededCount != 2 || ev.FailedCount != 0 || ev.PendingCount != 0 {
		t.Fatalf("promotion evaluation = %+v", ev)
	}
	if len(ev.Targets) != 2 || ev.Targets[0].HostUUID != "h2" || ev.Targets[0].State != "succeeded" || ev.Targets[0].CommandID != "c-h2" {
		t.Fatalf("promotion targets = %+v", ev.Targets)
	}
	stored := m.plans[0]
	if stored.Status != StatusCompleted || stored.CanaryDecision != CanaryDecisionPromoted || stored.CanaryEvaluatedAt == nil || stored.RolledBackAt != nil {
		t.Fatalf("stored promoted plan = %+v", stored)
	}
}

func TestEvaluateCanary_AutoRollbackStopsWaveAndDependents(t *testing.T) {
	p, m := newTestPlanner()
	now := time.Now().UTC()
	m.plans = []store.WavePlan{
		{PlanID: "p1", Name: "Canary wave", Status: StatusActive, WaveNumber: 1, CanaryTargets: []string{"h1", "h2"}},
		{PlanID: "p2", Name: "Dependent wave", Status: StatusPlanned, WaveNumber: 2, DependsOn: []string{"p1"}},
	}
	m.migrations = []store.Migration{
		{CommandID: "c-h1", HostUUID: "h1", State: int32(pb.MigrationStateSucceeded), UpdatedAt: now.Add(-time.Minute)},
		{CommandID: "c-h2", HostUUID: "h2", State: int32(pb.MigrationStateFailed), LastError: "reload failed", UpdatedAt: now.Add(-time.Minute)},
	}
	ev, err := p.EvaluateCanary(context.Background(), "p1", "operator-1")
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if ev.Decision != "rolled_back" || ev.WaveStatus != StatusRolledBack || ev.FailedCount != 1 || ev.SucceededCount != 1 {
		t.Fatalf("auto rollback evaluation = %+v", ev)
	}
	if !strings.Contains(ev.Reason, "h2") {
		t.Fatalf("rollback reason = %q, want failed host h2", ev.Reason)
	}
	stored := m.plans[0]
	if stored.Status != StatusRolledBack || stored.CanaryDecision != CanaryDecisionAutoRolledBack ||
		stored.RolledBackAt == nil || stored.RolledBackBy != "operator-1" || !strings.Contains(stored.RollbackReason, "h2") {
		t.Fatalf("stored auto-rolled-back plan = %+v", stored)
	}
	// The rolled-back dependency blocks activation of dependent waves.
	g := BuildGraph(m.plans)
	for _, n := range g.Nodes {
		if n.PlanID == "p2" {
			if n.Activatable || len(n.BlockedBy) != 1 || n.BlockedBy[0] != "p1" {
				t.Fatalf("dependent wave should be blocked by rolled-back p1: %+v", n)
			}
		}
	}
	if err := p.UpdateStatus(context.Background(), "p2", StatusActive); err == nil || !strings.Contains(err.Error(), "dependency") {
		t.Fatalf("activating dependent wave err = %v, want dependency block", err)
	}
}

func TestEvaluateCanary_RollingBackStateAlsoRollsBack(t *testing.T) {
	p, m := newTestPlanner()
	m.plans = []store.WavePlan{{PlanID: "p1", Name: "W", Status: StatusActive, WaveNumber: 1, CanaryTargets: []string{"h1"}}}
	m.migrations = []store.Migration{{HostUUID: "h1", State: int32(pb.MigrationStateRollingBack)}}
	ev, err := p.EvaluateCanary(context.Background(), "p1", "operator-1")
	if err != nil || ev.Decision != "rolled_back" || ev.Targets[0].State != "rolling_back" {
		t.Fatalf("rolling_back evaluation = %+v err=%v", ev, err)
	}
}

func TestEvaluateCanary_PendingAndValidationErrors(t *testing.T) {
	p, m := newTestPlanner()
	now := time.Now().UTC()
	m.plans = []store.WavePlan{{
		PlanID: "p1", Name: "W", Status: StatusActive, WaveNumber: 1,
		CanaryTargets: []string{"h1", "h2", "h3"},
	}}
	m.migrations = []store.Migration{
		{HostUUID: "h1", State: int32(pb.MigrationStateSucceeded), UpdatedAt: now},
		{HostUUID: "h2", State: int32(pb.MigrationStateApplying), UpdatedAt: now},
	}
	ev, err := p.EvaluateCanary(context.Background(), "p1", "operator-1")
	if err != nil {
		t.Fatalf("evaluate pending: %v", err)
	}
	if ev.Decision != "pending" || ev.WaveStatus != StatusActive || ev.SucceededCount != 1 || ev.PendingCount != 2 || ev.FailedCount != 0 {
		t.Fatalf("pending evaluation = %+v", ev)
	}
	stateByHost := map[string]string{}
	for _, sig := range ev.Targets {
		stateByHost[sig.HostUUID] = sig.State
	}
	if stateByHost["h1"] != "succeeded" || stateByHost["h2"] != "in_progress" || stateByHost["h3"] != "missing" {
		t.Fatalf("pending target states = %v", stateByHost)
	}
	if m.plans[0].Status != StatusActive || m.plans[0].CanaryEvaluatedAt == nil || m.plans[0].CanaryDecision != "" {
		t.Fatalf("pending plan = %+v", m.plans[0])
	}

	// Non-active wave, no canary targets, and missing plan errors.
	m.plans[0].Status = StatusCompleted
	if _, err := p.EvaluateCanary(context.Background(), "p1", "operator-1"); err == nil || !strings.Contains(err.Error(), "active wave plan") {
		t.Fatalf("completed wave evaluation err = %v", err)
	}
	m.plans[0].Status = StatusActive
	m.plans[0].CanaryTargets = []string{"  "}
	if _, err := p.EvaluateCanary(context.Background(), "p1", "operator-1"); err == nil || !strings.Contains(err.Error(), "no canary targets") {
		t.Fatalf("no canary targets err = %v", err)
	}
	if _, err := p.EvaluateCanary(context.Background(), "missing", "operator-1"); !errors.Is(err, ErrPlanNotFound) {
		t.Fatalf("missing plan evaluate err = %v, want ErrPlanNotFound", err)
	}
}
