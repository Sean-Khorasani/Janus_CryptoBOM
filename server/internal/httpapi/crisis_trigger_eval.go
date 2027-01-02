package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/store"
)

// crisisTriggerOutcome reports the result of evaluating one automatic crisis
// trigger rule.
type crisisTriggerOutcome struct {
	RuleID                   string `json:"rule_id"`
	RuleName                 string `json:"rule_name,omitempty"`
	TenantID                 string `json:"tenant_id,omitempty"`
	Status                   string `json:"status"` // triggered, skipped, error
	Reason                   string `json:"reason,omitempty"`
	MatchedFindings          int    `json:"matched_findings"`
	MinFindings              int    `json:"min_findings"`
	MinSeverity              int    `json:"min_severity"`
	PlanID                   string `json:"plan_id,omitempty"`
	ContainmentPolicyVersion string `json:"containment_policy_version,omitempty"`
	ContainmentError         string `json:"containment_error,omitempty"`
}

// evaluateCrisisTriggerRule assesses the rule tenant's current exposure and,
// when the matching finding threshold is met and no active plan for the
// scenario exists, creates a crisis plan and optionally activates containment.
func (a *API) evaluateCrisisTriggerRule(ctx context.Context, rule *store.CrisisTriggerRule, actor string, now time.Time) (*crisisTriggerOutcome, error) {
	now = now.UTC()
	out := &crisisTriggerOutcome{
		RuleID: rule.RuleID, RuleName: rule.Name, TenantID: rule.TenantID,
		Status: "skipped", MinFindings: rule.MinFindings, MinSeverity: rule.MinSeverity,
	}
	if !rule.Enabled {
		out.Reason = "disabled"
		return out, nil
	}
	if rule.CooldownMinutes > 0 && rule.LastTriggeredAt != nil {
		next := rule.LastTriggeredAt.Add(time.Duration(rule.CooldownMinutes) * time.Minute)
		if now.Before(next) {
			out.Reason = "cooldown_active"
			return out, nil
		}
	}
	scenario, err := crisis.ResolveScenario(rule.ScenarioID, rule.AffectedAlgorithms, "")
	if err != nil {
		return nil, err
	}
	plans, err := a.store.ListCrisisPlans(ctx, rule.TenantID)
	if err != nil {
		return nil, err
	}
	for _, p := range plans {
		if p.Status != crisis.PlanStatusResolved && p.ScenarioID == scenario.ID {
			out.Reason = "active_plan_exists"
			out.PlanID = p.PlanID
			return out, nil
		}
	}
	in, err := a.loadCrisisInput(ctx, rule.TenantID)
	if err != nil {
		return nil, err
	}
	assessment := crisis.Assess(scenario, in, now)
	matched := 0
	for _, action := range assessment.Actions {
		if action.Severity >= rule.MinSeverity {
			matched++
		}
	}
	out.MatchedFindings = matched
	if matched < rule.MinFindings {
		out.Reason = "threshold_not_met"
		return out, nil
	}
	title := rule.Title
	if title == "" {
		if scenario.ID == "custom" {
			title = rule.Name
		} else {
			title = scenario.Name
		}
	}
	if !validCrisisTitle(title) {
		title = scenario.Name
	}
	plan := &crisis.Plan{
		TenantID:         rule.TenantID,
		Title:            title,
		ScenarioID:       scenario.ID,
		Severity:         scenario.Severity,
		Status:           crisis.PlanStatusActive,
		CreatedBy:        actor,
		SchemaVersion:    crisis.SchemaVersion,
		Scenario:         assessment.Scenario,
		Summary:          assessment.Summary,
		BusinessServices: assessment.BusinessServices,
		Actions:          assessment.Actions,
	}
	if err := a.store.CreateCrisisPlan(ctx, plan); err != nil {
		return nil, err
	}
	out.PlanID = plan.PlanID
	if rule.AutoContain {
		contained, cerr := a.activateCrisisContainment(ctx, rule.TenantID, plan, actor, now)
		if cerr != nil {
			var ce *crisisContainmentError
			if errors.As(cerr, &ce) {
				out.ContainmentError = ce.message
			} else {
				out.ContainmentError = "containment activation failed"
			}
		} else {
			out.ContainmentPolicyVersion = contained.ContainmentPolicyVersion
			plan = contained
		}
	}
	if err := a.store.MarkCrisisTriggerFired(ctx, rule.TenantID, rule.RuleID, plan.PlanID, now); err != nil {
		return nil, err
	}
	triggered := now
	rule.LastTriggeredAt = &triggered
	rule.LastPlanID = plan.PlanID
	out.Status = "triggered"
	insertAuditFor(ctx, a.store, &store.AuditLog{
		TenantID: rule.TenantID,
		Username: actor,
		Action:   "CRISIS_TRIGGER_FIRE",
		Details: fmt.Sprintf("rule_id=%s name=%s plan_id=%s scenario=%s matched_findings=%d min_findings=%d min_severity=%d auto_contain=%t containment_policy=%s containment_error=%s tenant=%s",
			rule.RuleID, rule.Name, plan.PlanID, scenario.ID, matched, rule.MinFindings, rule.MinSeverity,
			rule.AutoContain, out.ContainmentPolicyVersion, out.ContainmentError, rule.TenantID),
	})
	if a.wsHub != nil {
		a.wsHub.BroadcastTenant(rule.TenantID, "crisis_triggered", map[string]string{
			"rule_id":  rule.RuleID,
			"plan_id":  plan.PlanID,
			"scenario": scenario.ID,
		})
	}
	return out, nil
}

// EvaluateDueCrisisTriggers evaluates enabled and due trigger rules once.
func (a *API) EvaluateDueCrisisTriggers(ctx context.Context, now time.Time) ([]crisisTriggerOutcome, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	rules, err := a.store.ListDueCrisisTriggerRules(ctx, now)
	if err != nil {
		return nil, err
	}
	outcomes := make([]crisisTriggerOutcome, 0, len(rules))
	for i := range rules {
		out, err := a.evaluateCrisisTriggerRule(ctx, &rules[i], "crisis-trigger", now)
		if err != nil {
			slog.Warn("crisis trigger evaluation failed", "rule_id", rules[i].RuleID, "tenant", rules[i].TenantID, "error", err)
			outcomes = append(outcomes, crisisTriggerOutcome{
				RuleID: rules[i].RuleID, RuleName: rules[i].Name, TenantID: rules[i].TenantID,
				Status: "error", Reason: "evaluation_failed",
				MinFindings: rules[i].MinFindings, MinSeverity: rules[i].MinSeverity,
			})
			continue
		}
		outcomes = append(outcomes, *out)
	}
	return outcomes, nil
}

// RunCrisisTriggerWorker periodically evaluates enabled automatic crisis
// containment trigger rules until ctx is cancelled.
func RunCrisisTriggerWorker(ctx context.Context, api *API, interval time.Duration) {
	if interval <= 0 {
		return
	}
	run := func() {
		runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		outcomes, err := api.EvaluateDueCrisisTriggers(runCtx, time.Now().UTC())
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("crisis trigger worker failed", "error", err)
			}
			return
		}
		triggered, failed := 0, 0
		for _, outcome := range outcomes {
			switch outcome.Status {
			case "triggered":
				triggered++
			case "error":
				failed++
			}
		}
		if triggered > 0 || failed > 0 {
			slog.Info("evaluated crisis trigger rules", "triggered", triggered, "errors", failed, "evaluated", len(outcomes))
		}
	}
	run()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

const crisisTriggerLiveThrottle = 5 * time.Second

// EvaluateCrisisTriggersForTenant evaluates all tenant trigger rules once.
// Disabled/cooldown/active-plan/threshold guards are applied by each rule.
func (a *API) EvaluateCrisisTriggersForTenant(ctx context.Context, tenant string, now time.Time) ([]crisisTriggerOutcome, error) {
	tenant = normalizeTenant(tenant)
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	rules, err := a.store.ListCrisisTriggerRules(ctx, tenant)
	if err != nil {
		return nil, err
	}
	outcomes := make([]crisisTriggerOutcome, 0, len(rules))
	for i := range rules {
		out, err := a.evaluateCrisisTriggerRule(ctx, &rules[i], "crisis-trigger", now)
		if err != nil {
			slog.Warn("live crisis trigger evaluation failed", "rule_id", rules[i].RuleID, "tenant", tenant, "error", err)
			outcomes = append(outcomes, crisisTriggerOutcome{
				RuleID: rules[i].RuleID, RuleName: rules[i].Name, TenantID: rules[i].TenantID,
				Status: "error", Reason: "evaluation_failed",
				MinFindings: rules[i].MinFindings, MinSeverity: rules[i].MinSeverity,
			})
			continue
		}
		outcomes = append(outcomes, *out)
	}
	return outcomes, nil
}

// EvaluateCrisisTriggersOnTelemetry is wired into telemetry ingestion so newly
// arrived findings can trigger plans/containment immediately. Evaluation is
// throttled per tenant to bound work under high-frequency streams; the
// background crisis trigger worker still evaluates rules on its interval.
func (a *API) EvaluateCrisisTriggersOnTelemetry(ctx context.Context, tenant string) {
	tenant = normalizeTenant(tenant)
	now := time.Now().UTC()
	a.crisisTriggerMu.Lock()
	if a.crisisTriggerLast == nil {
		a.crisisTriggerLast = map[string]time.Time{}
	}
	if last, ok := a.crisisTriggerLast[tenant]; ok && now.Sub(last) < crisisTriggerLiveThrottle {
		a.crisisTriggerMu.Unlock()
		return
	}
	if len(a.crisisTriggerLast) > 1024 {
		a.crisisTriggerLast = map[string]time.Time{}
	}
	a.crisisTriggerLast[tenant] = now
	a.crisisTriggerMu.Unlock()
	outcomes, err := a.EvaluateCrisisTriggersForTenant(ctx, tenant, now)
	if err != nil {
		slog.Warn("live crisis trigger evaluation failed", "tenant", tenant, "error", err)
		return
	}
	triggered, failed := 0, 0
	for _, outcome := range outcomes {
		switch outcome.Status {
		case "triggered":
			triggered++
		case "error":
			failed++
		}
	}
	if triggered > 0 || failed > 0 {
		slog.Info("live telemetry crisis trigger evaluation", "tenant", tenant, "triggered", triggered, "errors", failed)
	}
}
