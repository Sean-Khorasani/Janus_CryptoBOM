package store

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/crisis"
)

const crisisPlanColumns = `plan_id::text, tenant_id, title, scenario_id, severity, status,
  change_ticket, created_by, created_at, updated_at, resolved_at, schema_version,
  containment_policy_version, previous_policy_version, containment_activated_at, containment_activated_by,
  scenario::text, summary::text, business_services::text, traffic_blocks::text`

const crisisActionColumns = `action_id::text, finding_id, host_uuid, hostname, business_service,
  owner, criticality, title, algorithm, target_algorithm, severity, asset_ref, config_path,
  service, migration_profile, automation, automation_reason, suggestion_id,
  recipe_id, recipe_version, recipe_title, recipe_summary, recipe_payload,
  priority_score, priority_rank, priority_level, priority_factors::text, recommended_steps::text, status,
  command_id, case_id, last_error, verified_at, verified_by, verification_note, created_at, updated_at`

func scanCrisisPlan(row interface{ Scan(...any) error }) (*crisis.Plan, error) {
	var p crisis.Plan
	var scenarioRaw, summaryRaw, servicesRaw, trafficRaw string
	if err := row.Scan(
		&p.PlanID, &p.TenantID, &p.Title, &p.ScenarioID, &p.Severity, &p.Status,
		&p.ChangeTicket, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt, &p.ResolvedAt, &p.SchemaVersion,
		&p.ContainmentPolicyVersion, &p.PreviousPolicyVersion, &p.ContainmentActivatedAt, &p.ContainmentActivatedBy,
		&scenarioRaw, &summaryRaw, &servicesRaw, &trafficRaw,
	); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(scenarioRaw), &p.Scenario)
	_ = json.Unmarshal([]byte(summaryRaw), &p.Summary)
	_ = json.Unmarshal([]byte(servicesRaw), &p.BusinessServices)
	_ = json.Unmarshal([]byte(trafficRaw), &p.TrafficBlocks)
	if p.BusinessServices == nil {
		p.BusinessServices = []crisis.BusinessService{}
	}
	p.RefreshTrafficState()
	if p.Summary.PriorityCounts == nil {
		p.Summary.PriorityCounts = map[string]int{"P0": 0, "P1": 0, "P2": 0, "P3": 0}
	}
	p.Actions = []crisis.Action{}
	return &p, nil
}

func scanCrisisAction(row interface{ Scan(...any) error }) (crisis.Action, error) {
	var a crisis.Action
	var factorsRaw, stepsRaw, recipePayload string
	if err := row.Scan(
		&a.ActionID, &a.FindingID, &a.HostUUID, &a.Hostname, &a.BusinessService,
		&a.Owner, &a.Criticality, &a.Title, &a.Algorithm, &a.TargetAlgorithm, &a.Severity,
		&a.AssetRef, &a.ConfigPath, &a.Service, &a.MigrationProfile, &a.Automation,
		&a.AutomationReason, &a.SuggestionID,
		&a.RecipeID, &a.RecipeVersion, &a.RecipeTitle, &a.RecipeSummary, &recipePayload,
		&a.PriorityScore, &a.PriorityRank,
		&a.PriorityLevel, &factorsRaw, &stepsRaw, &a.Status, &a.CommandID, &a.CaseID,
		&a.LastError, &a.VerifiedAt, &a.VerifiedBy, &a.VerificationNote, &a.CreatedAt, &a.UpdatedAt,
	); err != nil {
		return a, err
	}
	if recipePayload != "" {
		a.RecipePayload = json.RawMessage(recipePayload)
	}
	_ = json.Unmarshal([]byte(factorsRaw), &a.PriorityFactors)
	if a.PriorityFactors == nil {
		a.PriorityFactors = []crisis.PriorityFactor{}
	}
	_ = json.Unmarshal([]byte(stepsRaw), &a.RecommendedSteps)
	if a.RecommendedSteps == nil {
		a.RecommendedSteps = []string{}
	}
	a.PriorityLabel = crisis.PriorityLabelForLevel(a.PriorityLevel)
	return a, nil
}

func crisisProgress(actions []crisis.Action) crisis.PlanProgress {
	var p crisis.PlanProgress
	for _, a := range actions {
		switch a.Status {
		case crisis.ActionStatusInProgress:
			p.InProgress++
		case crisis.ActionStatusBlocked:
			p.Blocked++
		case crisis.ActionStatusDone:
			p.Done++
		case crisis.ActionStatusDismissed:
			p.Dismissed++
		default:
			p.Open++
		}
		if a.CommandID != "" {
			p.AutoWithCommand++
		}
		if a.CaseID != "" {
			p.WithCase++
		}
	}
	return p
}

// CreateCrisisPlan persists a crisis response plan and its prioritized actions.
func (p *Postgres) CreateCrisisPlan(ctx context.Context, plan *crisis.Plan) error {
	if plan == nil {
		return errors.New("nil crisis plan")
	}
	if plan.PlanID == "" {
		plan.PlanID = uuid.NewString()
	}
	if plan.TenantID == "" {
		plan.TenantID = "default"
	}
	if plan.Status == "" {
		plan.Status = crisis.PlanStatusActive
	}
	if plan.SchemaVersion == "" {
		plan.SchemaVersion = crisis.SchemaVersion
	}
	now := time.Now().UTC()
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = now
	}
	plan.UpdatedAt = now

	scenarioRaw, err := json.Marshal(plan.Scenario)
	if err != nil {
		return err
	}
	summaryRaw, err := json.Marshal(plan.Summary)
	if err != nil {
		return err
	}
	servicesRaw, err := json.Marshal(plan.BusinessServices)
	if err != nil {
		return err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO crisis_plans
(plan_id, tenant_id, title, scenario_id, severity, status, change_ticket, created_by, created_at, updated_at, resolved_at, schema_version, scenario, summary, business_services)
VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14::jsonb,$15::jsonb)`,
		plan.PlanID, plan.TenantID, plan.Title, plan.Scenario.ID, plan.Scenario.Severity, plan.Status,
		plan.ChangeTicket, plan.CreatedBy, plan.CreatedAt, plan.UpdatedAt, plan.ResolvedAt, plan.SchemaVersion,
		string(scenarioRaw), string(summaryRaw), string(servicesRaw)); err != nil {
		return err
	}
	for i := range plan.Actions {
		a := &plan.Actions[i]
		if a.ActionID == "" {
			a.ActionID = uuid.NewString()
		}
		if a.Status == "" {
			a.Status = crisis.ActionStatusOpen
		}
		a.CreatedAt = now
		a.UpdatedAt = now
		if a.PriorityLabel == "" {
			a.PriorityLabel = crisis.PriorityLabelForLevel(a.PriorityLevel)
		}
		factorsRaw, err := json.Marshal(a.PriorityFactors)
		if err != nil {
			return err
		}
		stepsRaw, err := json.Marshal(a.RecommendedSteps)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO crisis_actions
(action_id, plan_id, tenant_id, finding_id, host_uuid, hostname, business_service, owner, criticality, title,
 algorithm, target_algorithm, severity, asset_ref, config_path, service, migration_profile, automation,
 automation_reason, suggestion_id, recipe_id, recipe_version, recipe_title, recipe_summary, recipe_payload,
 priority_score, priority_rank, priority_level, priority_factors,
 recommended_steps, status, command_id, case_id, last_error, verified_at, verified_by, verification_note, created_at, updated_at)
VALUES ($1::uuid,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29::jsonb,$30::jsonb,$31,$32,$33,$34,$35,$36,$37,$38,$39)`,
			a.ActionID, plan.PlanID, plan.TenantID, a.FindingID, a.HostUUID, a.Hostname, a.BusinessService,
			a.Owner, a.Criticality, a.Title, a.Algorithm, a.TargetAlgorithm, a.Severity, a.AssetRef,
			a.ConfigPath, a.Service, a.MigrationProfile, a.Automation, a.AutomationReason, a.SuggestionID,
			a.RecipeID, a.RecipeVersion, a.RecipeTitle, a.RecipeSummary, string(a.RecipePayload),
			a.PriorityScore, a.PriorityRank, a.PriorityLevel, string(factorsRaw), string(stepsRaw),
			a.Status, a.CommandID, a.CaseID, a.LastError, a.VerifiedAt, a.VerifiedBy, a.VerificationNote,
			a.CreatedAt, a.UpdatedAt); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	plan.Progress = crisisProgress(plan.Actions)
	plan.RefreshTrafficState()
	return nil
}

// GetCrisisPlan returns one tenant-scoped crisis plan with ordered actions.
func (p *Postgres) GetCrisisPlan(ctx context.Context, tenantID, planID string) (*crisis.Plan, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	plan, err := scanCrisisPlan(p.pool.QueryRow(ctx, `SELECT `+crisisPlanColumns+`
FROM crisis_plans WHERE tenant_id=$1 AND plan_id::text=$2`, tenantID, planID))
	if err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(ctx, `SELECT `+crisisActionColumns+`
FROM crisis_actions WHERE tenant_id=$1 AND plan_id::text=$2
ORDER BY priority_rank ASC, created_at ASC, action_id ASC`, tenantID, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanCrisisAction(rows)
		if err != nil {
			return nil, err
		}
		plan.Actions = append(plan.Actions, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	plan.Progress = crisisProgress(plan.Actions)
	return plan, nil
}

// ListCrisisPlans returns tenant crisis plans newest first without action rows
// but with progress counters.
func (p *Postgres) ListCrisisPlans(ctx context.Context, tenantID string) ([]crisis.Plan, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+crisisPlanColumns+`
FROM crisis_plans WHERE tenant_id=$1 ORDER BY created_at DESC, plan_id ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []crisis.Plan{}
	progress := map[string]*crisis.PlanProgress{}
	progRows, err := p.pool.Query(ctx, `SELECT plan_id::text, status, COALESCE(command_id,''), COALESCE(case_id,'')
FROM crisis_actions WHERE tenant_id=$1`, tenantID)
	if err == nil {
		for progRows.Next() {
			var planID, status, commandID, caseID string
			if scanErr := progRows.Scan(&planID, &status, &commandID, &caseID); scanErr == nil {
				pr, ok := progress[planID]
				if !ok {
					pr = &crisis.PlanProgress{}
					progress[planID] = pr
				}
				switch status {
				case crisis.ActionStatusInProgress:
					pr.InProgress++
				case crisis.ActionStatusBlocked:
					pr.Blocked++
				case crisis.ActionStatusDone:
					pr.Done++
				case crisis.ActionStatusDismissed:
					pr.Dismissed++
				default:
					pr.Open++
				}
				if commandID != "" {
					pr.AutoWithCommand++
				}
				if caseID != "" {
					pr.WithCase++
				}
			}
		}
		progRows.Close()
	}
	for rows.Next() {
		plan, err := scanCrisisPlan(rows)
		if err != nil {
			return nil, err
		}
		if pr, ok := progress[plan.PlanID]; ok {
			plan.Progress = *pr
		}
		out = append(out, *plan)
	}
	return out, rows.Err()
}

// UpdateCrisisPlanStatus updates a tenant plan's status and resolved timestamp.
func (p *Postgres) UpdateCrisisPlanStatus(ctx context.Context, tenantID, planID, status string, now time.Time) (*crisis.Plan, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	tag, err := p.pool.Exec(ctx, `UPDATE crisis_plans
SET status=$3,
    resolved_at = CASE WHEN $3 = 'resolved' THEN COALESCE(resolved_at, $4) ELSE NULL END,
    updated_at = $4
WHERE tenant_id=$1 AND plan_id::text=$2`, tenantID, planID, status, now)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	return p.GetCrisisPlan(ctx, tenantID, planID)
}

// SetCrisisPlanContainment records (or clears, when policyVersion is empty)
// the crisis containment policy state on a tenant plan.
func (p *Postgres) SetCrisisPlanContainment(ctx context.Context, tenantID, planID, policyVersion, previousVersion, actor string, now time.Time) (*crisis.Plan, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	tag, err := p.pool.Exec(ctx, `UPDATE crisis_plans
SET containment_policy_version=$3,
    previous_policy_version=$4,
    containment_activated_at = CASE WHEN $3 = '' THEN NULL ELSE $5::timestamptz END,
    containment_activated_by = CASE WHEN $3 = '' THEN '' ELSE $6 END,
    updated_at = $5::timestamptz
WHERE tenant_id=$1 AND plan_id::text=$2`, tenantID, planID, policyVersion, previousVersion, now, actor)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	return p.GetCrisisPlan(ctx, tenantID, planID)
}

// SetCrisisPlanTrafficBlocks replaces the tenant plan's operator-defined
// traffic block rules and returns the refreshed plan with effective state.
func (p *Postgres) SetCrisisPlanTrafficBlocks(ctx context.Context, tenantID, planID string, blocks []crisis.TrafficBlock) (*crisis.Plan, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if blocks == nil {
		blocks = []crisis.TrafficBlock{}
	}
	raw, err := json.Marshal(blocks)
	if err != nil {
		return nil, err
	}
	tag, err := p.pool.Exec(ctx, `UPDATE crisis_plans
SET traffic_blocks=$3::jsonb, updated_at=now()
WHERE tenant_id=$1 AND plan_id::text=$2`, tenantID, planID, string(raw))
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	return p.GetCrisisPlan(ctx, tenantID, planID)
}

// ListActiveCrisisTrafficBlocks returns traffic block rules from the tenant's
// unresolved plans that currently have active crisis containment. Agents
// enforce the merged rule set while these plans remain contained.
func (p *Postgres) ListActiveCrisisTrafficBlocks(ctx context.Context, tenantID string) ([]crisis.TrafficBlock, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT traffic_blocks::text FROM crisis_plans
WHERE tenant_id=$1
  AND status <> 'resolved'
  AND COALESCE(containment_policy_version, '') <> ''
  AND jsonb_array_length(traffic_blocks) > 0
ORDER BY plan_id ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []crisis.TrafficBlock{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var blocks []crisis.TrafficBlock
		if err := json.Unmarshal([]byte(raw), &blocks); err != nil {
			return nil, err
		}
		out = append(out, blocks...)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateCrisisActionVerification records verification outcome metadata on a
// crisis action (status, last_error, verification note, verifier and time).
func (p *Postgres) UpdateCrisisActionVerification(ctx context.Context, tenantID, planID, actionID, status, lastError, note, actor string, now time.Time) (*crisis.Action, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	row := p.pool.QueryRow(ctx, `UPDATE crisis_actions
SET status=$4, last_error=$5, verification_note=$6, verified_at=$7, verified_by=$8, updated_at=$7
WHERE tenant_id=$1 AND plan_id::text=$2 AND action_id::text=$3
RETURNING `+crisisActionColumns, tenantID, planID, actionID, status, lastError, note, now, actor)
	a, err := scanCrisisAction(row)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// UpdateCrisisAction updates action execution state. Empty status/commandID/
// caseID preserve the existing value; lastError is always replaced (pass "" to
// clear).
func (p *Postgres) UpdateCrisisAction(ctx context.Context, tenantID, planID, actionID, status, commandID, caseID, lastError string) (*crisis.Action, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `UPDATE crisis_actions
SET status = CASE WHEN $4 = '' THEN status ELSE $4 END,
    command_id = CASE WHEN $5 = '' THEN command_id ELSE $5 END,
    case_id = CASE WHEN $6 = '' THEN case_id ELSE $6 END,
    last_error = $7,
    updated_at = now()
WHERE tenant_id=$1 AND plan_id::text=$2 AND action_id::text=$3
RETURNING `+crisisActionColumns, tenantID, planID, actionID, status, commandID, caseID, lastError)
	a, err := scanCrisisAction(row)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// CrisisDrill stores one tenant-scoped tabletop drill snapshot. Report is
// populated on Get and omitted from list responses.
type CrisisDrill struct {
	DrillID    string          `json:"drill_id"`
	TenantID   string          `json:"tenant_id"`
	Actor      string          `json:"actor"`
	Title      string          `json:"title"`
	ScenarioID string          `json:"scenario_id"`
	Ready      bool            `json:"ready"`
	Status     string          `json:"status"`
	Score      int             `json:"score"`
	Passed     int             `json:"passed"`
	Warnings   int             `json:"warnings"`
	Failed     int             `json:"failed"`
	Report     json.RawMessage `json:"report,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

// CreateCrisisDrill persists a tabletop drill report for history/export.
func (p *Postgres) CreateCrisisDrill(ctx context.Context, d *CrisisDrill) error {
	if d == nil {
		return errors.New("nil crisis drill")
	}
	if d.DrillID == "" {
		d.DrillID = uuid.NewString()
	}
	if d.TenantID == "" {
		d.TenantID = "default"
	}
	if d.Status == "" {
		d.Status = "gaps"
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	if len(d.Report) == 0 {
		d.Report = json.RawMessage(`{}`)
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO crisis_drills
(drill_id, tenant_id, actor, title, scenario_id, ready, status, score, passed, warnings, failed, report, created_at)
VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13)`,
		d.DrillID, d.TenantID, d.Actor, d.Title, d.ScenarioID, d.Ready, d.Status,
		d.Score, d.Passed, d.Warnings, d.Failed, string(d.Report), d.CreatedAt)
	if err != nil {
		return err
	}
	d.Report = json.RawMessage(`{}`)
	return nil
}

// ListCrisisDrills returns tenant drill summaries newest first (bounded).
func (p *Postgres) ListCrisisDrills(ctx context.Context, tenantID string, limit int) ([]CrisisDrill, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := p.pool.Query(ctx, `SELECT drill_id::text, tenant_id, actor, title, scenario_id,
  ready, status, score, passed, warnings, failed, created_at
FROM crisis_drills WHERE tenant_id=$1
ORDER BY created_at DESC, drill_id ASC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CrisisDrill{}
	for rows.Next() {
		var d CrisisDrill
		if err := rows.Scan(&d.DrillID, &d.TenantID, &d.Actor, &d.Title, &d.ScenarioID,
			&d.Ready, &d.Status, &d.Score, &d.Passed, &d.Warnings, &d.Failed, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetCrisisDrill returns one tenant-scoped stored drill report.
func (p *Postgres) GetCrisisDrill(ctx context.Context, tenantID, drillID string) (*CrisisDrill, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var d CrisisDrill
	var report string
	err := p.pool.QueryRow(ctx, `SELECT drill_id::text, tenant_id, actor, title, scenario_id,
  ready, status, score, passed, warnings, failed, report::text, created_at
FROM crisis_drills WHERE tenant_id=$1 AND drill_id::text=$2`, tenantID, drillID).Scan(
		&d.DrillID, &d.TenantID, &d.Actor, &d.Title, &d.ScenarioID,
		&d.Ready, &d.Status, &d.Score, &d.Passed, &d.Warnings, &d.Failed, &report, &d.CreatedAt)
	if err != nil {
		return nil, err
	}
	d.Report = json.RawMessage(report)
	return &d, nil
}

// CrisisTriggerRule is a tenant-scoped automatic crisis containment trigger.
// Enabled rules are evaluated by the background worker against open matching
// findings; when thresholds are met a crisis plan is created and optionally
// activates a containment policy.
type CrisisTriggerRule struct {
	RuleID             string     `json:"rule_id"`
	TenantID           string     `json:"tenant_id"`
	Name               string     `json:"name"`
	Enabled            bool       `json:"enabled"`
	ScenarioID         string     `json:"scenario_id,omitempty"`
	AffectedAlgorithms []string   `json:"affected_algorithms"`
	Title              string     `json:"title,omitempty"`
	MinSeverity        int        `json:"min_severity"`
	MinFindings        int        `json:"min_findings"`
	AutoContain        bool       `json:"auto_contain"`
	CooldownMinutes    int        `json:"cooldown_minutes"`
	CreatedBy          string     `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	LastTriggeredAt    *time.Time `json:"last_triggered_at,omitempty"`
	LastPlanID         string     `json:"last_plan_id,omitempty"`
}

const crisisTriggerRuleColumns = `rule_id::text, tenant_id, name, enabled, scenario_id,
  affected_algorithms, title, min_severity, min_findings, auto_contain, cooldown_minutes,
  created_by, created_at, updated_at, last_triggered_at, last_plan_id`

func scanCrisisTriggerRule(row interface{ Scan(...any) error }) (*CrisisTriggerRule, error) {
	var r CrisisTriggerRule
	if err := row.Scan(&r.RuleID, &r.TenantID, &r.Name, &r.Enabled, &r.ScenarioID,
		&r.AffectedAlgorithms, &r.Title, &r.MinSeverity, &r.MinFindings, &r.AutoContain,
		&r.CooldownMinutes, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt, &r.LastTriggeredAt, &r.LastPlanID); err != nil {
		return nil, err
	}
	if r.AffectedAlgorithms == nil {
		r.AffectedAlgorithms = []string{}
	}
	return &r, nil
}

// ListCrisisTriggerRules returns tenant trigger rules newest first.
func (p *Postgres) ListCrisisTriggerRules(ctx context.Context, tenantID string) ([]CrisisTriggerRule, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+crisisTriggerRuleColumns+`
FROM crisis_trigger_rules WHERE tenant_id=$1 ORDER BY created_at DESC, rule_id ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CrisisTriggerRule{}
	for rows.Next() {
		r, err := scanCrisisTriggerRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// GetCrisisTriggerRule returns one tenant-scoped trigger rule.
func (p *Postgres) GetCrisisTriggerRule(ctx context.Context, tenantID, ruleID string) (*CrisisTriggerRule, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	return scanCrisisTriggerRule(p.pool.QueryRow(ctx, `SELECT `+crisisTriggerRuleColumns+`
FROM crisis_trigger_rules WHERE tenant_id=$1 AND rule_id::text=$2`, tenantID, ruleID))
}

// UpsertCrisisTriggerRuleForTenant creates or updates a tenant trigger rule.
func (p *Postgres) UpsertCrisisTriggerRuleForTenant(ctx context.Context, tenantID string, r *CrisisTriggerRule) error {
	if r == nil {
		return errors.New("nil crisis trigger rule")
	}
	if tenantID == "" {
		tenantID = "default"
	}
	if r.RuleID == "" {
		r.RuleID = uuid.NewString()
	}
	if r.AffectedAlgorithms == nil {
		r.AffectedAlgorithms = []string{}
	}
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = now
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO crisis_trigger_rules
(rule_id, tenant_id, name, enabled, scenario_id, affected_algorithms, title,
 min_severity, min_findings, auto_contain, cooldown_minutes, created_by, created_at, updated_at)
VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
ON CONFLICT (rule_id) DO UPDATE SET
  name=EXCLUDED.name,
  enabled=EXCLUDED.enabled,
  scenario_id=EXCLUDED.scenario_id,
  affected_algorithms=EXCLUDED.affected_algorithms,
  title=EXCLUDED.title,
  min_severity=EXCLUDED.min_severity,
  min_findings=EXCLUDED.min_findings,
  auto_contain=EXCLUDED.auto_contain,
  cooldown_minutes=EXCLUDED.cooldown_minutes,
  updated_at=EXCLUDED.updated_at
WHERE crisis_trigger_rules.tenant_id = EXCLUDED.tenant_id
RETURNING created_at, updated_at`,
		r.RuleID, tenantID, r.Name, r.Enabled, r.ScenarioID, r.AffectedAlgorithms, r.Title,
		r.MinSeverity, r.MinFindings, r.AutoContain, r.CooldownMinutes, r.CreatedBy, r.CreatedAt, r.UpdatedAt).Scan(&r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return err
	}
	r.TenantID = tenantID
	return nil
}

// DeleteCrisisTriggerRule removes one tenant-scoped trigger rule.
func (p *Postgres) DeleteCrisisTriggerRule(ctx context.Context, tenantID, ruleID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM crisis_trigger_rules WHERE tenant_id=$1 AND rule_id::text=$2`, tenantID, ruleID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ListDueCrisisTriggerRules returns enabled rules whose cooldown has elapsed,
// oldest-triggered first, bounded to 200 rules per worker pass.
func (p *Postgres) ListDueCrisisTriggerRules(ctx context.Context, now time.Time) ([]CrisisTriggerRule, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+crisisTriggerRuleColumns+`
FROM crisis_trigger_rules
WHERE enabled = TRUE
  AND (last_triggered_at IS NULL
       OR last_triggered_at <= $1::timestamptz - (cooldown_minutes * INTERVAL '1 minute'))
ORDER BY COALESCE(last_triggered_at, '1970-01-01'::timestamptz) ASC, rule_id ASC
LIMIT 200`, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CrisisTriggerRule{}
	for rows.Next() {
		r, err := scanCrisisTriggerRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// MarkCrisisTriggerFired records the last trigger time and created plan.
func (p *Postgres) MarkCrisisTriggerFired(ctx context.Context, tenantID, ruleID, planID string, now time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `UPDATE crisis_trigger_rules
SET last_triggered_at=$4, last_plan_id=$3, updated_at=$4
WHERE tenant_id=$1 AND rule_id::text=$2`, tenantID, ruleID, planID, now.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// CrisisActionCaseSyncResult reports crisis action/plan updates driven by an
// externally synchronized SOC case/ITSM ticket status.
type CrisisActionCaseSyncResult struct {
	ActionsUpdated    int      `json:"actions_updated"`
	PlanIDs           []string `json:"plan_ids"`
	AutoResolvedPlans []string `json:"auto_resolved_plans"`
	ReopenedPlans     []string `json:"reopened_plans"`
}

func appendUniqueString(list []string, value string) []string {
	for _, item := range list {
		if item == value {
			return list
		}
	}
	return append(list, value)
}

// SyncCrisisActionsFromCase propagates a resolved or reopened SOC case (from
// external ITSM ticket synchronization) into tenant crisis actions linked via
// case_id. Resolving marks open/in-progress/blocked actions done and
// auto-resolves completed plans; reopening marks done actions open and reopens
// resolved plans. Dismissed actions and already-resolved plans are preserved.
func (p *Postgres) SyncCrisisActionsFromCase(ctx context.Context, tenantID, caseID, caseStatus, note, actor string, now time.Time) (*CrisisActionCaseSyncResult, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	caseStatus = strings.ToLower(strings.TrimSpace(caseStatus))
	result := &CrisisActionCaseSyncResult{PlanIDs: []string{}, AutoResolvedPlans: []string{}, ReopenedPlans: []string{}}
	if caseStatus != "resolved" && caseStatus != "in_progress" {
		return result, nil
	}
	now = now.UTC()
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	actionIDs := []string{}
	planIDs := []string{}
	var rows pgx.Rows
	if caseStatus == "resolved" {
		rows, err = tx.Query(ctx, `SELECT a.action_id::text, a.plan_id::text
FROM crisis_actions a
JOIN crisis_plans p ON p.plan_id = a.plan_id AND p.tenant_id = a.tenant_id
WHERE a.tenant_id = $1 AND a.case_id = $2
  AND p.status <> 'resolved'
  AND a.status NOT IN ('done','dismissed')
ORDER BY a.plan_id, a.priority_rank
FOR UPDATE OF a`, tenantID, caseID)
	} else {
		rows, err = tx.Query(ctx, `SELECT a.action_id::text, a.plan_id::text
FROM crisis_actions a
JOIN crisis_plans p ON p.plan_id = a.plan_id AND p.tenant_id = a.tenant_id
WHERE a.tenant_id = $1 AND a.case_id = $2 AND a.status = 'done'
ORDER BY a.plan_id, a.priority_rank
FOR UPDATE OF a`, tenantID, caseID)
	}
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var actionID, planID string
		if err := rows.Scan(&actionID, &planID); err != nil {
			rows.Close()
			return nil, err
		}
		actionIDs = append(actionIDs, actionID)
		planIDs = appendUniqueString(planIDs, planID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	result.PlanIDs = planIDs
	if len(actionIDs) == 0 {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return result, nil
	}
	if caseStatus == "resolved" {
		tag, err := tx.Exec(ctx, `UPDATE crisis_actions
SET status='done', last_error='', verified_at=$3, verified_by=$4, verification_note=$5, updated_at=$3
WHERE tenant_id=$1 AND action_id::text = ANY($2::text[])`,
			tenantID, actionIDs, now, actor, note)
		if err != nil {
			return nil, err
		}
		result.ActionsUpdated = int(tag.RowsAffected())
		resolvedRows, err := tx.Query(ctx, `UPDATE crisis_plans p
SET status='resolved', resolved_at=$3, updated_at=$3
WHERE p.tenant_id=$1 AND p.plan_id::text = ANY($2::text[])
  AND p.status IN ('active','mitigating')
  AND NOT EXISTS (
    SELECT 1 FROM crisis_actions a
    WHERE a.plan_id = p.plan_id AND a.tenant_id = p.tenant_id
      AND a.status NOT IN ('done','dismissed')
  )
RETURNING p.plan_id::text`, tenantID, planIDs, now)
		if err != nil {
			return nil, err
		}
		for resolvedRows.Next() {
			var planID string
			if err := resolvedRows.Scan(&planID); err != nil {
				resolvedRows.Close()
				return nil, err
			}
			result.AutoResolvedPlans = append(result.AutoResolvedPlans, planID)
		}
		if err := resolvedRows.Err(); err != nil {
			resolvedRows.Close()
			return nil, err
		}
		resolvedRows.Close()
	} else {
		tag, err := tx.Exec(ctx, `UPDATE crisis_actions
SET status='open', last_error='', verified_at=$3, verified_by=$4, verification_note=$5, updated_at=$3
WHERE tenant_id=$1 AND action_id::text = ANY($2::text[])`,
			tenantID, actionIDs, now, actor, note)
		if err != nil {
			return nil, err
		}
		result.ActionsUpdated = int(tag.RowsAffected())
		reopenedRows, err := tx.Query(ctx, `UPDATE crisis_plans p
SET status='active', resolved_at=NULL, updated_at=$3
WHERE p.tenant_id=$1 AND p.plan_id::text = ANY($2::text[])
  AND p.status='resolved'
RETURNING p.plan_id::text`, tenantID, planIDs, now)
		if err != nil {
			return nil, err
		}
		for reopenedRows.Next() {
			var planID string
			if err := reopenedRows.Scan(&planID); err != nil {
				reopenedRows.Close()
				return nil, err
			}
			result.ReopenedPlans = append(result.ReopenedPlans, planID)
		}
		if err := reopenedRows.Err(); err != nil {
			reopenedRows.Close()
			return nil, err
		}
		reopenedRows.Close()
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// CrisisNarrativeRecord persists a generated advisory crisis narrative
// snapshot plus its reviewer sign-off and manual edit state. Report is the
// full JSON response stored at generation time and is omitted from list
// summaries.
type CrisisNarrativeRecord struct {
	NarrativeID  string          `json:"narrative_id"`
	TenantID     string          `json:"tenant_id"`
	PlanID       string          `json:"plan_id"`
	CreatedBy    string          `json:"created_by,omitempty"`
	Source       string          `json:"source"`
	Model        string          `json:"model,omitempty"`
	Audience     string          `json:"audience,omitempty"`
	ReviewStatus string          `json:"review_status"`
	ReviewNote   string          `json:"review_note,omitempty"`
	ReviewedBy   string          `json:"reviewed_by,omitempty"`
	ReviewedAt   *time.Time      `json:"reviewed_at,omitempty"`
	EditedBy     string          `json:"edited_by,omitempty"`
	EditedAt     *time.Time      `json:"edited_at,omitempty"`
	EditCount    int             `json:"edit_count,omitempty"`
	Report       json.RawMessage `json:"report,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
}

// CrisisNarrativeRevision is one manual edit snapshot of a narrative.
type CrisisNarrativeRevision struct {
	RevisionID     string          `json:"revision_id"`
	TenantID       string          `json:"tenant_id,omitempty"`
	NarrativeID    string          `json:"narrative_id"`
	RevisionNumber int             `json:"revision_number"`
	EditedBy       string          `json:"edited_by,omitempty"`
	EditNote       string          `json:"edit_note,omitempty"`
	Report         json.RawMessage `json:"report,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// CreateCrisisNarrative stores a generated narrative snapshot.
func (p *Postgres) CreateCrisisNarrative(ctx context.Context, n *CrisisNarrativeRecord) error {
	if n == nil {
		return errors.New("nil crisis narrative")
	}
	if n.TenantID == "" {
		n.TenantID = "default"
	}
	if n.NarrativeID == "" {
		n.NarrativeID = uuid.NewString()
	}
	if n.ReviewStatus == "" {
		n.ReviewStatus = "pending_review"
	}
	if n.Source == "" {
		n.Source = "deterministic_fallback"
	}
	if n.Audience == "" {
		n.Audience = "executive"
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	if len(n.Report) == 0 {
		n.Report = json.RawMessage(`{}`)
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO crisis_narratives
(narrative_id, tenant_id, plan_id, created_by, source, model, audience, review_status, review_note, reviewed_by, reviewed_at, edited_by, edited_at, edit_count, report, created_at)
VALUES ($1::uuid,$2,$3::uuid,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16)`,
		n.NarrativeID, n.TenantID, n.PlanID, n.CreatedBy, n.Source, n.Model, n.Audience, n.ReviewStatus,
		n.ReviewNote, n.ReviewedBy, n.ReviewedAt, n.EditedBy, n.EditedAt, n.EditCount, string(n.Report), n.CreatedAt)
	if err != nil {
		return err
	}
	n.Report = nil
	return nil
}

// GetCrisisNarrative returns one tenant-scoped narrative snapshot including report.
func (p *Postgres) GetCrisisNarrative(ctx context.Context, tenantID, narrativeID string) (*CrisisNarrativeRecord, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var n CrisisNarrativeRecord
	var report string
	err := p.pool.QueryRow(ctx, `SELECT narrative_id::text, tenant_id, plan_id::text, created_by, source, model, audience,
  review_status, review_note, reviewed_by, reviewed_at, edited_by, edited_at, edit_count, report::text, created_at
FROM crisis_narratives WHERE tenant_id=$1 AND narrative_id::text=$2`, tenantID, narrativeID).Scan(
		&n.NarrativeID, &n.TenantID, &n.PlanID, &n.CreatedBy, &n.Source, &n.Model, &n.Audience,
		&n.ReviewStatus, &n.ReviewNote, &n.ReviewedBy, &n.ReviewedAt, &n.EditedBy, &n.EditedAt, &n.EditCount,
		&report, &n.CreatedAt)
	if err != nil {
		return nil, err
	}
	n.Report = json.RawMessage(report)
	return &n, nil
}

// ListCrisisNarratives returns tenant/plan narrative summaries newest first.
func (p *Postgres) ListCrisisNarratives(ctx context.Context, tenantID, planID string, limit int) ([]CrisisNarrativeRecord, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := p.pool.Query(ctx, `SELECT narrative_id::text, tenant_id, plan_id::text, created_by, source, model, audience,
  review_status, review_note, reviewed_by, reviewed_at, edited_by, edited_at, edit_count, created_at
FROM crisis_narratives WHERE tenant_id=$1 AND plan_id::text=$2
ORDER BY created_at DESC, narrative_id ASC LIMIT $3`, tenantID, planID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CrisisNarrativeRecord{}
	for rows.Next() {
		var n CrisisNarrativeRecord
		if err := rows.Scan(&n.NarrativeID, &n.TenantID, &n.PlanID, &n.CreatedBy, &n.Source, &n.Model, &n.Audience,
			&n.ReviewStatus, &n.ReviewNote, &n.ReviewedBy, &n.ReviewedAt, &n.EditedBy, &n.EditedAt, &n.EditCount,
			&n.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ReviewCrisisNarrative records an approved/rejected reviewer sign-off.
func (p *Postgres) ReviewCrisisNarrative(ctx context.Context, tenantID, narrativeID, decision, note, actor string, now time.Time) (*CrisisNarrativeRecord, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	decision = strings.ToLower(strings.TrimSpace(decision))
	if decision != "approved" && decision != "rejected" {
		return nil, errors.New("decision must be approved or rejected")
	}
	var n CrisisNarrativeRecord
	err := p.pool.QueryRow(ctx, `UPDATE crisis_narratives
SET review_status=$3, review_note=$4, reviewed_by=$5, reviewed_at=$6
WHERE tenant_id=$1 AND narrative_id::text=$2
RETURNING narrative_id::text, tenant_id, plan_id::text, created_by, source, model, audience,
  review_status, review_note, reviewed_by, reviewed_at, edited_by, edited_at, edit_count, created_at`,
		tenantID, narrativeID, decision, note, actor, now.UTC()).Scan(
		&n.NarrativeID, &n.TenantID, &n.PlanID, &n.CreatedBy, &n.Source, &n.Model, &n.Audience,
		&n.ReviewStatus, &n.ReviewNote, &n.ReviewedBy, &n.ReviewedAt, &n.EditedBy, &n.EditedAt, &n.EditCount,
		&n.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &n, nil
}

// EditCrisisNarrative replaces the narrative content with a validated manual
// edit, stores a revision snapshot, resets reviewer sign-off to pending_review
// and updates edit metadata atomically.
func (p *Postgres) EditCrisisNarrative(ctx context.Context, tenantID, narrativeID string, report json.RawMessage, editedBy, note string, now time.Time) (*CrisisNarrativeRecord, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if len(report) == 0 {
		return nil, errors.New("empty crisis narrative report")
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var existingReport string
	var editCount int
	if err := tx.QueryRow(ctx, `SELECT report::text, edit_count FROM crisis_narratives
WHERE tenant_id=$1 AND narrative_id::text=$2 FOR UPDATE`, tenantID, narrativeID).Scan(&existingReport, &editCount); err != nil {
		return nil, err
	}
	nextCount := editCount + 1
	ts := now.UTC()
	if _, err := tx.Exec(ctx, `INSERT INTO crisis_narrative_revisions
(revision_id, narrative_id, tenant_id, revision_number, report, edited_by, edit_note, created_at)
VALUES ($1::uuid,$2::uuid,$3,$4,$5::jsonb,$6,$7,$8)`,
		uuid.NewString(), narrativeID, tenantID, nextCount, string(report), editedBy, note, ts); err != nil {
		return nil, err
	}
	var n CrisisNarrativeRecord
	var updatedReport string
	err = tx.QueryRow(ctx, `UPDATE crisis_narratives
SET report=$3::jsonb, review_status='pending_review', review_note='', reviewed_by='', reviewed_at=NULL,
    edited_by=$4, edited_at=$5, edit_count=$6
WHERE tenant_id=$1 AND narrative_id::text=$2
RETURNING narrative_id::text, tenant_id, plan_id::text, created_by, source, model, audience,
  review_status, review_note, reviewed_by, reviewed_at, edited_by, edited_at, edit_count, report::text, created_at`,
		tenantID, narrativeID, string(report), editedBy, ts, nextCount).Scan(
		&n.NarrativeID, &n.TenantID, &n.PlanID, &n.CreatedBy, &n.Source, &n.Model, &n.Audience,
		&n.ReviewStatus, &n.ReviewNote, &n.ReviewedBy, &n.ReviewedAt, &n.EditedBy, &n.EditedAt, &n.EditCount,
		&updatedReport, &n.CreatedAt)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	n.Report = json.RawMessage(updatedReport)
	return &n, nil
}

// ListCrisisNarrativeRevisions returns manual edit snapshots newest first.
func (p *Postgres) ListCrisisNarrativeRevisions(ctx context.Context, tenantID, narrativeID string, limit int) ([]CrisisNarrativeRevision, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := p.pool.Query(ctx, `SELECT revision_id::text, tenant_id, narrative_id::text, revision_number,
  edited_by, edit_note, report::text, created_at
FROM crisis_narrative_revisions WHERE tenant_id=$1 AND narrative_id::text=$2
ORDER BY revision_number DESC LIMIT $3`, tenantID, narrativeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CrisisNarrativeRevision{}
	for rows.Next() {
		var r CrisisNarrativeRevision
		var report string
		if err := rows.Scan(&r.RevisionID, &r.TenantID, &r.NarrativeID, &r.RevisionNumber,
			&r.EditedBy, &r.EditNote, &report, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Report = json.RawMessage(report)
		out = append(out, r)
	}
	return out, rows.Err()
}

// CrisisPlanRef identifies one tenant crisis plan for background verification.
type CrisisPlanRef struct {
	TenantID string `json:"tenant_id"`
	PlanID   string `json:"plan_id"`
}

// ListCrisisPlansDueVerification returns non-resolved crisis plans that have at
// least one non-dismissed action whose verification is missing or older than
// cutoff, oldest plans first (bounded to 100 plans per pass).
func (p *Postgres) ListCrisisPlansDueVerification(ctx context.Context, cutoff time.Time) ([]CrisisPlanRef, error) {
	rows, err := p.pool.Query(ctx, `
SELECT p.tenant_id, p.plan_id::text
FROM crisis_plans p
WHERE p.status IN ('active','mitigating')
  AND EXISTS (
    SELECT 1 FROM crisis_actions a
    WHERE a.tenant_id = p.tenant_id AND a.plan_id = p.plan_id
      AND a.status <> 'dismissed'
      AND (a.verified_at IS NULL OR a.verified_at < $1)
  )
ORDER BY p.created_at ASC, p.plan_id ASC
LIMIT 100`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CrisisPlanRef{}
	for rows.Next() {
		var ref CrisisPlanRef
		if err := rows.Scan(&ref.TenantID, &ref.PlanID); err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}

const crisisPortfolioMaxServices = 100

// CrisisPortfolioSummary aggregates tenant crisis plans/actions for portfolio
// views without loading every plan/action row into application memory.
type CrisisPortfolioSummary struct {
	PlansTotal               int64            `json:"plans_total"`
	PlansByStatus            map[string]int64 `json:"plans_by_status"`
	PlansBySeverity          map[string]int64 `json:"plans_by_severity"`
	OpenPlans                int64            `json:"open_plans"`
	ContainmentActivePlans   int64            `json:"containment_active_plans"`
	OldestOpenPlanAgeSeconds int64            `json:"oldest_open_plan_age_seconds"`
	ActionsTotal             int64            `json:"actions_total"`
	ActionsByStatus          map[string]int64 `json:"actions_by_status"`
	ActionsByAutomation      map[string]int64 `json:"actions_by_automation"`
	OpenActions              int64            `json:"open_actions"`
	BlockedActions           int64            `json:"blocked_actions"`
	VerifiedActions          int64            `json:"verified_actions"`
	SLABreachedActions       int64            `json:"sla_breached_actions"`
	LinkedCases              int64            `json:"linked_cases"`
	OpenLinkedCases          int64            `json:"open_linked_cases"`
}

// CrisisPortfolioService aggregates open-plan exposure and action workload for
// one business service across a tenant's crisis plans.
type CrisisPortfolioService struct {
	BusinessService    string `json:"business_service"`
	Criticality        string `json:"criticality"`
	Plans              int64  `json:"plans"`
	OpenFindings       int64  `json:"open_findings"`
	CriticalFindings   int64  `json:"critical_findings"`
	HighFindings       int64  `json:"high_findings"`
	AssetsAffected     int64  `json:"assets_affected"`
	ActionsTotal       int64  `json:"actions_total"`
	ActionsOpen        int64  `json:"actions_open"`
	ActionsBlocked     int64  `json:"actions_blocked"`
	ActionsDone        int64  `json:"actions_done"`
	AutoActions        int64  `json:"auto_actions"`
	SLABreachedActions int64  `json:"sla_breached_actions"`
}

// CrisisPortfolio is the tenant-scoped SQL-aggregated crisis portfolio view.
type CrisisPortfolio struct {
	TenantID          string                   `json:"tenant_id"`
	GeneratedAt       time.Time                `json:"generated_at"`
	Summary           CrisisPortfolioSummary   `json:"summary"`
	Services          []CrisisPortfolioService `json:"services"`
	ServicesTruncated bool                     `json:"services_truncated"`
}

func crisisCriticalityRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func mergeCrisisCriticality(dst *string, value string) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if normalized == "" {
		return
	}
	if crisisCriticalityRank(normalized) > crisisCriticalityRank(*dst) {
		*dst = normalized
	}
}

// CrisisPortfolio aggregates tenant crisis plans, actions, SLA breaches and
// open business-service exposure in SQL for large-fleet portfolio views.
func (p *Postgres) CrisisPortfolio(ctx context.Context, tenantID string, now time.Time) (*CrisisPortfolio, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	out := &CrisisPortfolio{
		TenantID: tenantID, GeneratedAt: now, Services: []CrisisPortfolioService{},
		Summary: CrisisPortfolioSummary{
			PlansByStatus:       map[string]int64{"active": 0, "mitigating": 0, "resolved": 0},
			PlansBySeverity:     map[string]int64{"critical": 0, "high": 0},
			ActionsByStatus:     map[string]int64{"open": 0, "in_progress": 0, "blocked": 0, "done": 0, "dismissed": 0},
			ActionsByAutomation: map[string]int64{"auto": 0, "assisted": 0, "manual": 0},
		},
	}

	var plansTotal, activePlans, mitigatingPlans, resolvedPlans, criticalPlans, highPlans, containmentActive, oldestOpen int64
	if err := p.pool.QueryRow(ctx, `SELECT
  count(*),
  count(*) FILTER (WHERE status='active'),
  count(*) FILTER (WHERE status='mitigating'),
  count(*) FILTER (WHERE status='resolved'),
  count(*) FILTER (WHERE severity='critical'),
  count(*) FILTER (WHERE severity='high'),
  count(*) FILTER (WHERE COALESCE(containment_policy_version,'') <> ''),
  COALESCE(MAX(GREATEST(0, EXTRACT(EPOCH FROM ($2::timestamptz - created_at)))) FILTER (WHERE status IN ('active','mitigating'))::bigint, 0)
FROM crisis_plans WHERE tenant_id=$1`, tenantID, now).Scan(
		&plansTotal, &activePlans, &mitigatingPlans, &resolvedPlans, &criticalPlans, &highPlans,
		&containmentActive, &oldestOpen); err != nil {
		return nil, err
	}
	out.Summary.PlansTotal = plansTotal
	out.Summary.PlansByStatus["active"] = activePlans
	out.Summary.PlansByStatus["mitigating"] = mitigatingPlans
	out.Summary.PlansByStatus["resolved"] = resolvedPlans
	out.Summary.PlansBySeverity["critical"] = criticalPlans
	out.Summary.PlansBySeverity["high"] = highPlans
	out.Summary.OpenPlans = activePlans + mitigatingPlans
	out.Summary.ContainmentActivePlans = containmentActive
	out.Summary.OldestOpenPlanAgeSeconds = oldestOpen

	var actionsTotal, openActions, inProgressActions, blockedActions, doneActions, dismissedActions int64
	var autoActions, assistedActions, manualActions, verifiedActions, nonTerminalActions int64
	var linkedCases, openLinkedCases int64
	if err := p.pool.QueryRow(ctx, `SELECT
  count(*),
  count(*) FILTER (WHERE status='open'),
  count(*) FILTER (WHERE status='in_progress'),
  count(*) FILTER (WHERE status='blocked'),
  count(*) FILTER (WHERE status='done'),
  count(*) FILTER (WHERE status='dismissed'),
  count(*) FILTER (WHERE automation='auto'),
  count(*) FILTER (WHERE automation='assisted'),
  count(*) FILTER (WHERE automation='manual'),
  count(*) FILTER (WHERE verified_at IS NOT NULL),
  count(*) FILTER (WHERE status NOT IN ('done','dismissed')),
  count(DISTINCT case_id) FILTER (WHERE COALESCE(case_id,'') <> ''),
  count(DISTINCT case_id) FILTER (WHERE COALESCE(case_id,'') <> '' AND status NOT IN ('done','dismissed'))
FROM crisis_actions WHERE tenant_id=$1`, tenantID).Scan(
		&actionsTotal, &openActions, &inProgressActions, &blockedActions, &doneActions, &dismissedActions,
		&autoActions, &assistedActions, &manualActions, &verifiedActions, &nonTerminalActions,
		&linkedCases, &openLinkedCases); err != nil {
		return nil, err
	}
	out.Summary.ActionsTotal = actionsTotal
	out.Summary.ActionsByStatus["open"] = openActions
	out.Summary.ActionsByStatus["in_progress"] = inProgressActions
	out.Summary.ActionsByStatus["blocked"] = blockedActions
	out.Summary.ActionsByStatus["done"] = doneActions
	out.Summary.ActionsByStatus["dismissed"] = dismissedActions
	out.Summary.ActionsByAutomation["auto"] = autoActions
	out.Summary.ActionsByAutomation["assisted"] = assistedActions
	out.Summary.ActionsByAutomation["manual"] = manualActions
	out.Summary.OpenActions = nonTerminalActions
	out.Summary.BlockedActions = blockedActions
	out.Summary.VerifiedActions = verifiedActions
	out.Summary.LinkedCases = linkedCases
	out.Summary.OpenLinkedCases = openLinkedCases

	slaCase := `CASE upper(COALESCE(a.priority_level,''))
    WHEN 'P0' THEN 4 WHEN 'P1' THEN 24 WHEN 'P2' THEN 72 ELSE 168 END`
	slaOverride := `COALESCE(NULLIF(c.resolution_hours,0), ` + slaCase + `)`
	if err := p.pool.QueryRow(ctx, `SELECT count(*)
FROM crisis_actions a
JOIN crisis_plans p ON p.plan_id = a.plan_id AND p.tenant_id = a.tenant_id
LEFT JOIN case_sla_policies c ON c.tenant_id = a.tenant_id
  AND c.priority = CASE upper(COALESCE(a.priority_level,''))
    WHEN 'P0' THEN 'critical' WHEN 'P1' THEN 'high' WHEN 'P2' THEN 'medium' ELSE 'low' END
WHERE a.tenant_id=$1 AND a.status NOT IN ('done','dismissed')
  AND $2::timestamptz > p.created_at + (`+slaOverride+` * INTERVAL '1 hour')`, tenantID, now).Scan(&out.Summary.SLABreachedActions); err != nil {
		return nil, err
	}

	services := map[string]*CrisisPortfolioService{}
	ensureService := func(name string) *CrisisPortfolioService {
		if existing, ok := services[name]; ok {
			return existing
		}
		svc := &CrisisPortfolioService{BusinessService: name}
		services[name] = svc
		return svc
	}

	serviceRows, err := p.pool.Query(ctx, `SELECT
  COALESCE(svc->>'business_service',''),
  COALESCE(svc->>'criticality',''),
  count(DISTINCT p.plan_id)::bigint,
  COALESCE(sum(COALESCE((svc->>'open_findings')::int,0)),0)::bigint,
  COALESCE(sum(COALESCE((svc->>'critical_findings')::int,0)),0)::bigint,
  COALESCE(sum(COALESCE((svc->>'high_findings')::int,0)),0)::bigint,
  COALESCE(sum(COALESCE((svc->>'assets_affected')::int,0)),0)::bigint
FROM crisis_plans p
CROSS JOIN LATERAL jsonb_array_elements(COALESCE(p.business_services,'[]'::jsonb)) svc
WHERE p.tenant_id=$1 AND p.status <> 'resolved' AND COALESCE(svc->>'business_service','') <> ''
GROUP BY 1,2`, tenantID)
	if err != nil {
		return nil, err
	}
	for serviceRows.Next() {
		var name, criticality string
		var planCount, openFindings, criticalFindings, highFindings, assetsAffected int64
		if err := serviceRows.Scan(&name, &criticality, &planCount, &openFindings, &criticalFindings, &highFindings, &assetsAffected); err != nil {
			serviceRows.Close()
			return nil, err
		}
		svc := ensureService(name)
		mergeCrisisCriticality(&svc.Criticality, criticality)
		svc.Plans += planCount
		svc.OpenFindings += openFindings
		svc.CriticalFindings += criticalFindings
		svc.HighFindings += highFindings
		svc.AssetsAffected += assetsAffected
	}
	serviceRows.Close()
	if err := serviceRows.Err(); err != nil {
		return nil, err
	}

	actionServiceRows, err := p.pool.Query(ctx, `SELECT
  COALESCE(a.business_service,''),
  COALESCE(MAX(a.criticality),''),
  count(*)::bigint,
  count(*) FILTER (WHERE a.status NOT IN ('done','dismissed'))::bigint,
  count(*) FILTER (WHERE a.status='blocked')::bigint,
  count(*) FILTER (WHERE a.status='done')::bigint,
  count(*) FILTER (WHERE a.automation='auto')::bigint,
  count(*) FILTER (WHERE a.status NOT IN ('done','dismissed')
    AND $2::timestamptz > p.created_at + (`+slaOverride+` * INTERVAL '1 hour'))::bigint
FROM crisis_actions a
JOIN crisis_plans p ON p.plan_id = a.plan_id AND p.tenant_id = a.tenant_id
LEFT JOIN case_sla_policies c ON c.tenant_id = a.tenant_id
  AND c.priority = CASE upper(COALESCE(a.priority_level,''))
    WHEN 'P0' THEN 'critical' WHEN 'P1' THEN 'high' WHEN 'P2' THEN 'medium' ELSE 'low' END
WHERE a.tenant_id=$1 AND p.status <> 'resolved' AND COALESCE(a.business_service,'') <> ''
GROUP BY 1`, tenantID, now)
	if err != nil {
		return nil, err
	}
	for actionServiceRows.Next() {
		var name, criticality string
		var total, open, blocked, done, auto, slaBreached int64
		if err := actionServiceRows.Scan(&name, &criticality, &total, &open, &blocked, &done, &auto, &slaBreached); err != nil {
			actionServiceRows.Close()
			return nil, err
		}
		svc := ensureService(name)
		mergeCrisisCriticality(&svc.Criticality, criticality)
		svc.ActionsTotal += total
		svc.ActionsOpen += open
		svc.ActionsBlocked += blocked
		svc.ActionsDone += done
		svc.AutoActions += auto
		svc.SLABreachedActions += slaBreached
	}
	actionServiceRows.Close()
	if err := actionServiceRows.Err(); err != nil {
		return nil, err
	}

	serviceList := make([]CrisisPortfolioService, 0, len(services))
	for _, svc := range services {
		serviceList = append(serviceList, *svc)
	}
	sort.SliceStable(serviceList, func(i, j int) bool {
		if serviceList[i].ActionsOpen != serviceList[j].ActionsOpen {
			return serviceList[i].ActionsOpen > serviceList[j].ActionsOpen
		}
		if serviceList[i].OpenFindings != serviceList[j].OpenFindings {
			return serviceList[i].OpenFindings > serviceList[j].OpenFindings
		}
		if crisisCriticalityRank(serviceList[i].Criticality) != crisisCriticalityRank(serviceList[j].Criticality) {
			return crisisCriticalityRank(serviceList[i].Criticality) > crisisCriticalityRank(serviceList[j].Criticality)
		}
		return serviceList[i].BusinessService < serviceList[j].BusinessService
	})
	if len(serviceList) > crisisPortfolioMaxServices {
		out.ServicesTruncated = true
		serviceList = serviceList[:crisisPortfolioMaxServices]
	}
	out.Services = serviceList
	return out, nil
}
