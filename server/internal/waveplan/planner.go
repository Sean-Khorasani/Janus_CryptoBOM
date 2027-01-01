// Package waveplan implements migration wave planning for Janus CryptoBOM (WAVE-01 / WP-022).
//
// Wave plans are planning artifacts — they group assets and algorithm targets into
// sequenced migration batches. They do NOT drive automated execution.
// See docs/GUIDE.md §10 (migration wave planning) for operator usage.
package waveplan

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

// WaveStatus values.
const (
	StatusPlanned    = "planned"
	StatusActive     = "active"
	StatusCompleted  = "completed"
	StatusCancelled  = "cancelled"
	StatusRolledBack = "rolled_back"
)

// CanaryDecision values recorded on a wave plan after evaluation.
const (
	CanaryDecisionPromoted       = "promoted"
	CanaryDecisionAutoRolledBack = "auto_rolled_back"
	CanaryDecisionManualRollback = "manual_rollback"
)

// ErrPlanNotFound is returned by Rollback and EvaluateCanary (and Delete) when
// the plan ID does not exist in the planner's tenant scope.
var ErrPlanNotFound = errors.New("wave plan not found")

// ValidStatuses is the complete set of allowed wave plan statuses.
var ValidStatuses = map[string]bool{
	StatusPlanned:    true,
	StatusActive:     true,
	StatusCompleted:  true,
	StatusCancelled:  true,
	StatusRolledBack: true,
}

// Planner provides wave plan CRUD operations and basic validation.
type Planner struct {
	store  store.Store
	tenant string // WP-020: scopes all reads/writes to this tenant ("" = fleet-wide)
}

// New builds a Planner scoped to a tenant. Pass "" for fleet-wide (single-tenant) behavior.
func New(s store.Store, tenant string) *Planner {
	return &Planner{store: s, tenant: tenant}
}

// Create validates and persists a new wave plan.
func (p *Planner) Create(ctx context.Context, plan *store.WavePlan, createdBy string) error {
	if err := validate(plan); err != nil {
		return err
	}
	// Validate dependency references against existing plans (WP-022). A fresh
	// plan cannot form a cycle (existing plans cannot reference its new ID), so
	// we only need to reject references to non-existent plans here.
	if len(plan.DependsOn) > 0 {
		existing, err := p.store.GetWavePlans(ctx, p.tenant)
		if err != nil {
			return err
		}
		known := make(map[string]bool, len(existing))
		for _, e := range existing {
			known[e.PlanID] = true
		}
		for _, dep := range plan.DependsOn {
			if !known[dep] {
				return fmt.Errorf("depends_on references unknown wave plan %q", dep)
			}
		}
	}
	plan.PlanID = uuid.NewString()
	plan.Status = StatusPlanned
	plan.CreatedBy = createdBy
	plan.CreatedAt = time.Now().UTC()
	plan.UpdatedAt = plan.CreatedAt
	plan.TenantID = p.tenant
	return p.store.CreateWavePlan(ctx, plan)
}

// List returns all wave plans ordered by wave_number then created_at.
func (p *Planner) List(ctx context.Context) ([]store.WavePlan, error) {
	return p.store.GetWavePlans(ctx, p.tenant)
}

// UpdateStatus transitions a wave plan to a new status, enforcing allowed transitions.
// Allowed: planned→active, active→completed, active→cancelled, planned→cancelled.
// Rolling back must go through Rollback or EvaluateCanary so rollback metadata
// and audit details are recorded.
func (p *Planner) UpdateStatus(ctx context.Context, planID, newStatus string) error {
	if newStatus == StatusRolledBack {
		return errors.New("rolling back a wave requires the rollback endpoint")
	}
	if !ValidStatuses[newStatus] {
		return fmt.Errorf("invalid status %q", newStatus)
	}
	plans, err := p.store.GetWavePlans(ctx, p.tenant)
	if err != nil {
		return err
	}
	var plan *store.WavePlan
	for i := range plans {
		if plans[i].PlanID == planID {
			plan = &plans[i]
			break
		}
	}
	if plan == nil {
		return errors.New("wave plan not found")
	}
	if err := checkTransition(plan.Status, newStatus); err != nil {
		return err
	}
	// Dependency-safe activation (WP-022): a wave may only become active once
	// every wave it depends on has reached "completed".
	if newStatus == StatusActive {
		if blockers := incompleteDependencies(plan, plans); len(blockers) > 0 {
			return fmt.Errorf("cannot activate: %d dependency wave(s) not yet completed: %v", len(blockers), blockers)
		}
	}
	plan.Status = newStatus
	return p.store.UpdateWavePlan(ctx, plan)
}

// incompleteDependencies returns the plan_ids of dependencies that have not yet
// reached "completed". Unknown references are ignored here (surfaced by the
// graph endpoint instead).
func incompleteDependencies(plan *store.WavePlan, all []store.WavePlan) []string {
	status := make(map[string]string, len(all))
	for _, p := range all {
		status[p.PlanID] = p.Status
	}
	var blockers []string
	for _, dep := range plan.DependsOn {
		if dep == plan.PlanID {
			continue
		}
		if st, ok := status[dep]; ok && st != StatusCompleted {
			blockers = append(blockers, dep)
		}
	}
	return blockers
}

// Delete removes a wave plan. Only planned or cancelled plans can be deleted.
func (p *Planner) Delete(ctx context.Context, planID string) error {
	plans, err := p.store.GetWavePlans(ctx, p.tenant)
	if err != nil {
		return err
	}
	for _, wp := range plans {
		if wp.PlanID == planID {
			if wp.Status == StatusActive || wp.Status == StatusCompleted || wp.Status == StatusRolledBack {
				return fmt.Errorf("cannot delete a %s wave plan; cancel it first", wp.Status)
			}
			return p.store.DeleteWavePlan(ctx, planID)
		}
	}
	return ErrPlanNotFound
}

// Rollback records an operator-initiated rollback campaign for a wave plan in
// active or completed state. The wave becomes terminally rolled_back with
// actor, timestamp and optional reason recorded; dependent waves remain
// blocked because a rolled_back dependency is not completed.
func (p *Planner) Rollback(ctx context.Context, planID, actor, reason string) (*store.WavePlan, error) {
	reason = strings.TrimSpace(reason)
	if len(reason) > 500 {
		return nil, errors.New("rollback reason must be at most 500 characters")
	}
	if strings.ContainsAny(reason, "\r\n\x00") {
		return nil, errors.New("rollback reason must not contain control characters")
	}
	plans, err := p.store.GetWavePlans(ctx, p.tenant)
	if err != nil {
		return nil, err
	}
	var plan *store.WavePlan
	for i := range plans {
		if plans[i].PlanID == planID {
			plan = &plans[i]
			break
		}
	}
	if plan == nil {
		return nil, ErrPlanNotFound
	}
	if err := checkTransition(plan.Status, StatusRolledBack); err != nil {
		return nil, fmt.Errorf("cannot roll back: %w", err)
	}
	now := time.Now().UTC()
	plan.Status = StatusRolledBack
	plan.RolledBackAt = &now
	plan.RolledBackBy = actor
	plan.RollbackReason = reason
	plan.CanaryDecision = CanaryDecisionManualRollback
	plan.CanaryEvaluatedAt = &now
	plan.UpdatedAt = now
	if err := p.store.UpdateWavePlan(ctx, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

// CanaryTargetSignal reports the latest non-dry-run migration state for one
// canary target host. State is one of missing, pending, in_progress,
// rolling_back, succeeded or failed.
type CanaryTargetSignal struct {
	HostUUID       string `json:"host_uuid"`
	CommandID      string `json:"command_id,omitempty"`
	State          string `json:"state"`
	MigrationState int32  `json:"migration_state,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

// CanaryEvaluation is the result of evaluating a wave plan's canary cohort
// against migration outcomes. Decision is pending, promoted or rolled_back.
type CanaryEvaluation struct {
	PlanID            string               `json:"plan_id"`
	WaveStatus        string               `json:"wave_status"`
	Decision          string               `json:"decision"`
	Reason            string               `json:"reason,omitempty"`
	Targets           []CanaryTargetSignal `json:"targets"`
	CanaryTargetCount int                  `json:"canary_target_count"`
	SucceededCount    int                  `json:"succeeded_count"`
	FailedCount       int                  `json:"failed_count"`
	PendingCount      int                  `json:"pending_count"`
	EvaluatedAt       time.Time            `json:"evaluated_at"`
}

func migrationSignalState(state int32) string {
	switch state {
	case int32(pb.MigrationStateSucceeded):
		return "succeeded"
	case int32(pb.MigrationStateFailed):
		return "failed"
	case int32(pb.MigrationStateRollingBack):
		return "rolling_back"
	case int32(pb.MigrationStatePending), int32(pb.MigrationStateLocked),
		int32(pb.MigrationStateApplying), int32(pb.MigrationStateValidating):
		return "in_progress"
	default:
		return "pending"
	}
}

// migrationMoreRecent reports whether candidate is newer than current.
func migrationMoreRecent(candidate, current store.Migration) bool {
	ct, cur := candidate.UpdatedAt, current.UpdatedAt
	if ct.IsZero() {
		ct = candidate.IssuedAt
	}
	if cur.IsZero() {
		cur = current.IssuedAt
	}
	if !ct.Equal(cur) {
		return ct.After(cur)
	}
	return candidate.IssuedAt.After(current.IssuedAt)
}

// EvaluateCanary evaluates the canary phase of an active wave plan against the
// latest non-dry-run migration outcome for each configured canary target:
//   - any failed/rolling_back target → automatic rollback: wave becomes
//     rolled_back with canary_decision auto_rolled_back and stops dependents;
//   - every target succeeded → promotion: wave becomes completed with
//     canary_decision promoted;
//   - otherwise (missing/in-progress migrations) → pending: the evaluation
//     timestamp is recorded and the wave stays active.
func (p *Planner) EvaluateCanary(ctx context.Context, planID, actor string) (*CanaryEvaluation, error) {
	plans, err := p.store.GetWavePlans(ctx, p.tenant)
	if err != nil {
		return nil, err
	}
	var plan *store.WavePlan
	for i := range plans {
		if plans[i].PlanID == planID {
			plan = &plans[i]
			break
		}
	}
	if plan == nil {
		return nil, ErrPlanNotFound
	}
	if plan.Status != StatusActive {
		return nil, fmt.Errorf("canary evaluation requires an active wave plan (current status %q)", plan.Status)
	}
	seen := map[string]bool{}
	targets := make([]string, 0, len(plan.CanaryTargets))
	for _, host := range plan.CanaryTargets {
		host = strings.TrimSpace(host)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		targets = append(targets, host)
	}
	if len(targets) == 0 {
		return nil, errors.New("wave plan has no canary targets configured")
	}

	migrations, err := p.store.Migrations(ctx, p.tenant)
	if err != nil {
		return nil, err
	}
	latestByHost := map[string]store.Migration{}
	for _, m := range migrations {
		if m.DryRun || !seen[m.HostUUID] {
			continue
		}
		if cur, ok := latestByHost[m.HostUUID]; !ok || migrationMoreRecent(m, cur) {
			latestByHost[m.HostUUID] = m
		}
	}

	now := time.Now().UTC()
	ev := &CanaryEvaluation{
		PlanID:            plan.PlanID,
		WaveStatus:        plan.Status,
		Targets:           make([]CanaryTargetSignal, 0, len(targets)),
		CanaryTargetCount: len(targets),
		EvaluatedAt:       now,
	}
	failedHosts := make([]string, 0)
	for _, host := range targets {
		sig := CanaryTargetSignal{HostUUID: host, State: "missing"}
		if m, ok := latestByHost[host]; ok {
			sig.CommandID = m.CommandID
			sig.MigrationState = m.State
			sig.State = migrationSignalState(m.State)
			sig.LastError = m.LastError
		}
		switch sig.State {
		case "succeeded":
			ev.SucceededCount++
		case "failed", "rolling_back":
			ev.FailedCount++
			failedHosts = append(failedHosts, host)
		default:
			ev.PendingCount++
		}
		ev.Targets = append(ev.Targets, sig)
	}

	switch {
	case len(failedHosts) > 0:
		reason := fmt.Sprintf("canary target(s) failed: %s", strings.Join(failedHosts, ", "))
		if len(reason) > 500 {
			reason = reason[:500]
		}
		plan.Status = StatusRolledBack
		plan.RolledBackAt = &now
		plan.RolledBackBy = actor
		plan.RollbackReason = reason
		plan.CanaryDecision = CanaryDecisionAutoRolledBack
		plan.CanaryEvaluatedAt = &now
		plan.UpdatedAt = now
		ev.Decision = "rolled_back"
		ev.Reason = reason
		ev.WaveStatus = StatusRolledBack
		if err := p.store.UpdateWavePlan(ctx, plan); err != nil {
			return nil, err
		}
	case ev.SucceededCount == ev.CanaryTargetCount:
		plan.Status = StatusCompleted
		plan.CanaryDecision = CanaryDecisionPromoted
		plan.CanaryEvaluatedAt = &now
		plan.UpdatedAt = now
		ev.Decision = "promoted"
		ev.WaveStatus = StatusCompleted
		if err := p.store.UpdateWavePlan(ctx, plan); err != nil {
			return nil, err
		}
	default:
		plan.CanaryEvaluatedAt = &now
		plan.UpdatedAt = now
		ev.Decision = "pending"
		ev.Reason = fmt.Sprintf("%d of %d canary target(s) succeeded; awaiting remaining migrations", ev.SucceededCount, ev.CanaryTargetCount)
		if err := p.store.UpdateWavePlan(ctx, plan); err != nil {
			return nil, err
		}
	}
	return ev, nil
}

// SuggestCanaryCohort returns a deterministic canary subset of a wave plan's assets — the
// first ceil(percent%) of the wave's unique host ids in sorted order. It is a PLANNING aid
// (consistent with this package's planning-only design, WP-022): it does not enqueue or
// execute anything; operators review the suggestion and set plan.CanaryTargets before
// activating the wave. percent must be 1..100; a wave with assets always yields at least one
// canary host, and the result never exceeds the wave's asset count.
func (p *Planner) SuggestCanaryCohort(plan *store.WavePlan, percent int) ([]string, error) {
	if plan == nil {
		return nil, errors.New("wave plan is required")
	}
	if percent < 1 || percent > 100 {
		return nil, fmt.Errorf("canary percent must be between 1 and 100 (got %d)", percent)
	}
	// Deterministic, deduplicated ordering so the same wave always yields the same cohort.
	seen := make(map[string]bool, len(plan.AssetIDs))
	hosts := make([]string, 0, len(plan.AssetIDs))
	for _, a := range plan.AssetIDs {
		if a != "" && !seen[a] {
			seen[a] = true
			hosts = append(hosts, a)
		}
	}
	if len(hosts) == 0 {
		return nil, errors.New("wave plan has no assets to select a canary cohort from")
	}
	sort.Strings(hosts)
	// Ceiling division so a non-zero percent of a non-empty fleet is always >= 1 host.
	n := (len(hosts)*percent + 99) / 100
	if n < 1 {
		n = 1
	}
	if n > len(hosts) {
		n = len(hosts)
	}
	return hosts[:n], nil
}

// ReadinessChecklist returns the pre-activation checklist items for a wave plan.
// Callers display this to operators before they activate a wave.
func ReadinessChecklist() []string {
	return []string{
		"All assets in wave have completed a discovery scan",
		"Critical and high findings reviewed and triaged",
		"Dry-run migration simulation passed for a representative asset",
		"Rollback plan documented",
		"Stakeholder approval recorded in audit log",
		"Monitoring alerts configured for target services",
	}
}

// validApprovalPolicies is the complete set of allowed approval_policy values.
var validApprovalPolicies = map[string]bool{
	"":         true,
	"auto":     true,
	"operator": true,
	"admin":    true,
}

func validate(plan *store.WavePlan) error {
	if plan.Name == "" {
		return errors.New("wave plan name is required")
	}
	if plan.WaveNumber < 1 {
		return errors.New("wave_number must be >= 1")
	}
	if plan.TargetDate != nil && plan.StartDate != nil && plan.TargetDate.Before(*plan.StartDate) {
		return errors.New("target_date must not be before start_date")
	}
	if !validApprovalPolicies[plan.ApprovalPolicy] {
		return fmt.Errorf("approval_policy must be one of auto, operator, admin (got %q)", plan.ApprovalPolicy)
	}
	if plan.BudgetHours < 0 {
		return errors.New("budget_hours must be >= 0")
	}
	if plan.ActualHours < 0 {
		return errors.New("actual_hours must be >= 0")
	}
	return nil
}

func checkTransition(from, to string) error {
	allowed := map[string]map[string]bool{
		StatusPlanned:    {StatusActive: true, StatusCancelled: true},
		StatusActive:     {StatusCompleted: true, StatusCancelled: true, StatusRolledBack: true},
		StatusCompleted:  {StatusRolledBack: true},
		StatusCancelled:  {},
		StatusRolledBack: {},
	}
	if !allowed[from][to] {
		return fmt.Errorf("cannot transition wave plan from %q to %q", from, to)
	}
	return nil
}
