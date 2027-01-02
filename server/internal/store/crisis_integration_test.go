package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for schema 119 crisis response plans/actions plus the
// tenant-scoped suggestion listing used by the crisis assessment engine.
func TestCrisisPlansAndSuggestionsLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("crisis-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("crisis-other-%d", time.Now().UnixNano())
	host := tenant + "-host"
	otherHost := other + "-host"
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM crisis_narratives WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM crisis_actions WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM crisis_plans WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM crisis_drills WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM crisis_trigger_rules WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM llm_suggestions WHERE finding_id LIKE $1 OR finding_id LIKE $2`, tenant+"%", other+"%")
		_, _ = pg.pool.Exec(ctx, `DELETE FROM llm_analysis_jobs WHERE finding_id LIKE $1 OR finding_id LIKE $2`, tenant+"%", other+"%")
		_, _ = pg.pool.Exec(ctx, `DELETE FROM telemetry_payloads WHERE host_uuid IN ($1,$2)`, host, otherHost)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	for _, item := range []struct{ tenantID, host string }{{tenant, host}, {other, otherHost}} {
		if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
			HostUuid: item.host, Hostname: "crisis-" + item.host, OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
		}, "127.0.0.1", item.tenantID); err != nil {
			t.Fatalf("upsert agent: %v", err)
		}
	}

	// Finding + analysis job + flagged remediation suggestion for the tenant,
	// and an unrelated finding/suggestion in the other tenant.
	findingID := tenant + "-f1"
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId: tenant + "-tel", HostUuid: host,
		ScanStartedUnix: time.Now().Add(-time.Minute).Unix(), ScanFinishedUnix: time.Now().Unix(),
		Findings: []*pb.CryptoFinding{
			{FindingId: findingID, Severity: 5, Title: "RSA TLS", Description: "d", AssetRef: "/etc/nginx/nginx.conf:12", Algorithm: "RSA-2048", PolicyRuleId: "R1", MigrationProfile: "hybrid"},
		},
	}); err != nil {
		t.Fatalf("insert telemetry: %v", err)
	}
	jobID := tenant + "-job"
	if err := pg.CreateAnalysisJob(ctx, &LLMAnalysisJob{
		JobID: jobID, FindingID: findingID, JobType: "remediation_suggestion", Status: "completed", CreatedBy: "op-a",
	}); err != nil {
		t.Fatalf("create analysis job: %v", err)
	}
	sugID := tenant + "-s1"
	if err := pg.CreateSuggestion(ctx, &LLMSuggestion{
		SuggestionID: sugID, JobID: jobID, FindingID: findingID, RecommendationType: "config_change",
		ValidationStatus: "passed", CandidatePatch: "--- a/etc/nginx/nginx.conf\n+++ b/etc/nginx/nginx.conf\n@@ -1 +1 @@\n-a\n+b\n",
		Model: "test", PromptVersion: "v1",
	}); err != nil {
		t.Fatalf("create suggestion: %v", err)
	}
	reviewed, err := pg.SetSuggestionReview(ctx, sugID, "approved", "reviewer-1", "ok")
	if err != nil || reviewed.ReviewDecision != "approved" || reviewed.ReviewedBy != "reviewer-1" {
		t.Fatalf("review suggestion = %+v err=%v", reviewed, err)
	}
	// Other-tenant finding/suggestion must not leak into tenant listing.
	otherFinding := other + "-f1"
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId: other + "-tel", HostUuid: otherHost,
		ScanStartedUnix: time.Now().Add(-time.Minute).Unix(), ScanFinishedUnix: time.Now().Unix(),
		Findings: []*pb.CryptoFinding{
			{FindingId: otherFinding, Severity: 4, Title: "RSA", Description: "d", AssetRef: "/etc/a.conf", Algorithm: "RSA", PolicyRuleId: "R1", MigrationProfile: "m"},
		},
	}); err != nil {
		t.Fatalf("insert other telemetry: %v", err)
	}
	if err := pg.CreateAnalysisJob(ctx, &LLMAnalysisJob{JobID: other + "-job", FindingID: otherFinding, JobType: "remediation_suggestion", Status: "completed"}); err != nil {
		t.Fatalf("create other job: %v", err)
	}
	if err := pg.CreateSuggestion(ctx, &LLMSuggestion{
		SuggestionID: other + "-s1", JobID: other + "-job", FindingID: otherFinding, RecommendationType: "config_change",
		ValidationStatus: "passed", CandidatePatch: "--- a/etc/a.conf\n+++ b/etc/a.conf\n@@ -1 +1 @@\n-a\n+b\n",
	}); err != nil {
		t.Fatalf("create other suggestion: %v", err)
	}

	suggestions, err := pg.ListSuggestionsForTenant(ctx, tenant)
	if err != nil || len(suggestions) != 1 || suggestions[0].SuggestionID != sugID ||
		suggestions[0].FindingID != findingID || suggestions[0].ReviewDecision != "approved" ||
		suggestions[0].ReviewedBy != "reviewer-1" || suggestions[0].ValidationStatus != "passed" {
		t.Fatalf("tenant suggestions = %+v err=%v", suggestions, err)
	}
	otherSuggestions, err := pg.ListSuggestionsForTenant(ctx, other)
	if err != nil || len(otherSuggestions) != 1 || otherSuggestions[0].SuggestionID != other+"-s1" {
		t.Fatalf("other tenant suggestions = %+v err=%v", otherSuggestions, err)
	}

	// Persist a crisis plan with prioritized actions.
	scenario, _ := crisis.ScenarioByID("qday_public_key")
	now := time.Now().UTC().Truncate(time.Microsecond)
	plan := &crisis.Plan{
		TenantID:      tenant,
		Title:         "Q-Day response",
		ScenarioID:    scenario.ID,
		Severity:      scenario.Severity,
		Status:        crisis.PlanStatusActive,
		ChangeTicket:  "CHG-9",
		CreatedBy:     "op-a",
		SchemaVersion: crisis.SchemaVersion,
		Scenario:      scenario,
		Summary: crisis.Summary{
			AssetsTotal: 1, AssetsAffected: 1, BusinessServicesAffected: 1, OpenFindings: 2,
			CriticalFindings: 1, HighFindings: 1, AutoActions: 1, ManualActions: 1,
			PriorityCounts:   map[string]int{"P0": 1, "P1": 1, "P2": 0, "P3": 0},
			TopPriorityLevel: "P0",
		},
		BusinessServices: []crisis.BusinessService{
			{BusinessService: "Payments", PriorityRank: 1, PriorityScore: 82, PriorityLevel: "P0", Criticality: "critical", Owners: []string{"alice"}, AssetsTotal: 1, AssetsAffected: 1, OpenFindings: 2, CriticalFindings: 1, HighFindings: 1, AutoActions: 1, ManualActions: 1},
		},
		Actions: []crisis.Action{
			{
				FindingID: findingID, HostUUID: host, Hostname: "crisis-" + host, BusinessService: "Payments", Owner: "alice",
				Criticality: "critical", Title: "RSA TLS", Algorithm: "RSA-2048", TargetAlgorithm: "ML-KEM-768/1024 + ML-DSA-65/87",
				Severity: 5, AssetRef: "/etc/nginx/nginx.conf:12", ConfigPath: "/etc/nginx/nginx.conf", Service: "nginx",
				MigrationProfile: "hybrid", Automation: crisis.AutomationAuto, AutomationReason: "approved validated suggestion",
				SuggestionID: sugID, PriorityScore: 80, PriorityRank: 1, PriorityLevel: "P0", PriorityLabel: "immediate",
				PriorityFactors:  []crisis.PriorityFactor{{Code: "business_criticality", Points: 40, Detail: "critical"}},
				RecommendedSteps: []string{"dry-run", "active", "verify"},
				Status:           crisis.ActionStatusOpen,
			},
			{
				FindingID: tenant + "-f2", HostUUID: host, Hostname: "crisis-" + host, BusinessService: "Payments", Owner: "alice",
				Criticality: "critical", Title: "Legacy TLS protocol", Algorithm: "TLSv1.1", TargetAlgorithm: "ML-KEM-768/1024 + ML-DSA-65/87",
				Severity: 4, AssetRef: "/etc/nginx/nginx.conf:8", ConfigPath: "/etc/nginx/nginx.conf", Service: "nginx",
				MigrationProfile: "hybrid", Automation: crisis.AutomationAuto,
				AutomationReason: "deterministic recipe nginx.tls_protocols v1", PriorityScore: 65, PriorityRank: 2, PriorityLevel: "P1", PriorityLabel: "high",
				RecipeID: "nginx.tls_protocols", RecipeVersion: 1, RecipeTitle: "Nginx TLS 1.3 protocols",
				RecipeSummary:    "replace ssl_protocols directives with TLSv1.3",
				RecipePayload:    json.RawMessage(`{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_protocols","version":1,"parameters":{"protocols":["TLSv1.3"]}}`),
				PriorityFactors:  []crisis.PriorityFactor{{Code: "finding_severity", Points: 25, Detail: "high"}},
				RecommendedSteps: []string{"run deterministic recipe"},
				Status:           crisis.ActionStatusOpen,
			},
		},
	}
	if err := pg.CreateCrisisPlan(ctx, plan); err != nil {
		t.Fatalf("create crisis plan: %v", err)
	}
	if plan.PlanID == "" || plan.Actions[0].ActionID == "" || plan.Actions[1].ActionID == "" ||
		plan.Progress.Open != 2 || plan.CreatedAt.IsZero() {
		t.Fatalf("created plan = %+v", plan)
	}
	loaded, err := pg.GetCrisisPlan(ctx, tenant, plan.PlanID)
	if err != nil {
		t.Fatalf("get crisis plan: %v", err)
	}
	if loaded.Title != "Q-Day response" || loaded.ChangeTicket != "CHG-9" || loaded.SchemaVersion != crisis.SchemaVersion ||
		loaded.Scenario.ID != "qday_public_key" || len(loaded.Actions) != 2 ||
		loaded.Actions[0].FindingID != findingID || loaded.Actions[0].Automation != crisis.AutomationAuto ||
		loaded.Actions[0].SuggestionID != sugID || len(loaded.Actions[0].PriorityFactors) == 0 ||
		loaded.Actions[0].RecommendedSteps[0] != "dry-run" ||
		loaded.Actions[1].RecipeID != "nginx.tls_protocols" || loaded.Actions[1].RecipeVersion != 1 ||
		loaded.Actions[1].RecipeTitle != "Nginx TLS 1.3 protocols" ||
		loaded.Actions[1].RecipeSummary != "replace ssl_protocols directives with TLSv1.3" ||
		string(loaded.Actions[1].RecipePayload) != `{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_protocols","version":1,"parameters":{"protocols":["TLSv1.3"]}}` ||
		loaded.Summary.PriorityCounts["P0"] != 1 || loaded.Progress.Open != 2 ||
		len(loaded.BusinessServices) != 1 || loaded.BusinessServices[0].BusinessService != "Payments" {
		t.Fatalf("loaded plan = %+v", loaded)
	}
	if _, err := pg.GetCrisisPlan(ctx, other, plan.PlanID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err = %v, want ErrNoRows", err)
	}
	// Traffic block rules round-trip but stay inactive until containment is active.
	trafficRules, err := crisis.NormalizeTrafficBlocks([]crisis.TrafficBlock{
		{CIDR: "203.0.113.9", Direction: "inbound", Protocol: "tcp", Port: 443},
		{CIDR: "198.51.100.0/24"},
	})
	if err != nil {
		t.Fatalf("normalize traffic rules: %v", err)
	}
	staged, err := pg.SetCrisisPlanTrafficBlocks(ctx, tenant, plan.PlanID, trafficRules)
	if err != nil {
		t.Fatalf("set traffic blocks: %v", err)
	}
	if len(staged.TrafficBlocks) != 2 || staged.TrafficBlocks[0].CIDR != "198.51.100.0/24" ||
		staged.TrafficBlocks[1].CIDR != "203.0.113.9/32" ||
		staged.TrafficPolicyVersion != crisis.TrafficPolicyVersion(trafficRules) || staged.TrafficBlockingActive {
		t.Fatalf("staged traffic plan = %+v", staged)
	}
	if _, err := pg.SetCrisisPlanTrafficBlocks(ctx, other, plan.PlanID, trafficRules); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant set traffic blocks err = %v, want ErrNoRows", err)
	}
	if _, err := pg.SetCrisisPlanTrafficBlocks(ctx, tenant, "missing-plan", trafficRules); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing plan set traffic blocks err = %v, want ErrNoRows", err)
	}
	if activeBlocks, err := pg.ListActiveCrisisTrafficBlocks(ctx, tenant); err != nil || len(activeBlocks) != 0 {
		t.Fatalf("staged active traffic blocks = %+v err=%v", activeBlocks, err)
	}
	listed, err := pg.ListCrisisPlans(ctx, tenant)
	if err != nil || len(listed) != 1 || listed[0].PlanID != plan.PlanID || listed[0].Progress.Open != 2 || len(listed[0].Actions) != 0 {
		t.Fatalf("list plans = %+v err=%v", listed, err)
	}
	otherList, err := pg.ListCrisisPlans(ctx, other)
	if err != nil || len(otherList) != 0 {
		t.Fatalf("other list plans = %+v err=%v", otherList, err)
	}

	// Action state updates preserve existing command/case IDs on empty args.
	firstActionID := plan.Actions[0].ActionID
	updated, err := pg.UpdateCrisisAction(ctx, tenant, plan.PlanID, firstActionID, crisis.ActionStatusInProgress, "cmd-1", "", "")
	if err != nil || updated.Status != crisis.ActionStatusInProgress || updated.CommandID != "cmd-1" || updated.LastError != "" {
		t.Fatalf("update action in progress = %+v err=%v", updated, err)
	}
	updated, err = pg.UpdateCrisisAction(ctx, tenant, plan.PlanID, firstActionID, crisis.ActionStatusBlocked, "", "case-1", "window closed")
	if err != nil || updated.Status != crisis.ActionStatusBlocked || updated.CommandID != "cmd-1" || updated.CaseID != "case-1" || updated.LastError != "window closed" {
		t.Fatalf("update action blocked = %+v err=%v", updated, err)
	}
	if _, err := pg.UpdateCrisisAction(ctx, tenant, plan.PlanID, "missing-action", crisis.ActionStatusDone, "", "", ""); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("update missing action err = %v, want ErrNoRows", err)
	}
	if _, err := pg.UpdateCrisisAction(ctx, other, plan.PlanID, firstActionID, crisis.ActionStatusDone, "", "", ""); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant update action err = %v, want ErrNoRows", err)
	}
	loaded, _ = pg.GetCrisisPlan(ctx, tenant, plan.PlanID)
	if loaded.Progress.Blocked != 1 || loaded.Progress.AutoWithCommand != 1 || loaded.Progress.WithCase != 1 || loaded.Progress.Open != 1 {
		t.Fatalf("plan progress after action updates = %+v", loaded.Progress)
	}

	// Plan status transitions and resolved_at handling.
	mitigating, err := pg.UpdateCrisisPlanStatus(ctx, tenant, plan.PlanID, crisis.PlanStatusMitigating, now)
	if err != nil || mitigating.Status != crisis.PlanStatusMitigating || mitigating.ResolvedAt != nil {
		t.Fatalf("mitigating plan = %+v err=%v", mitigating, err)
	}
	resolved, err := pg.UpdateCrisisPlanStatus(ctx, tenant, plan.PlanID, crisis.PlanStatusResolved, now.Add(time.Minute))
	if err != nil || resolved.Status != crisis.PlanStatusResolved || resolved.ResolvedAt == nil {
		t.Fatalf("resolved plan = %+v err=%v", resolved, err)
	}
	reopened, err := pg.UpdateCrisisPlanStatus(ctx, tenant, plan.PlanID, crisis.PlanStatusActive, now.Add(2*time.Minute))
	if err != nil || reopened.Status != crisis.PlanStatusActive || reopened.ResolvedAt != nil {
		t.Fatalf("reopened plan = %+v err=%v", reopened, err)
	}
	if _, err := pg.UpdateCrisisPlanStatus(ctx, other, plan.PlanID, crisis.PlanStatusResolved, now); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant status update err = %v, want ErrNoRows", err)
	}

	// Crisis containment activation state round-trip and clear.
	activatedAt := now.Add(3 * time.Minute)
	contained, err := pg.SetCrisisPlanContainment(ctx, tenant, plan.PlanID, "crisis-test-v1", "nist-pqc-2026.1", "op-a", activatedAt)
	if err != nil {
		t.Fatalf("set containment: %v", err)
	}
	if contained.ContainmentPolicyVersion != "crisis-test-v1" || contained.PreviousPolicyVersion != "nist-pqc-2026.1" ||
		contained.ContainmentActivatedBy != "op-a" || contained.ContainmentActivatedAt == nil ||
		!contained.ContainmentActivatedAt.Equal(activatedAt) {
		t.Fatalf("contained plan = %+v", contained)
	}
	reloadedPlan, err := pg.GetCrisisPlan(ctx, tenant, plan.PlanID)
	if err != nil || reloadedPlan.ContainmentPolicyVersion != "crisis-test-v1" ||
		reloadedPlan.PreviousPolicyVersion != "nist-pqc-2026.1" || reloadedPlan.ContainmentActivatedBy != "op-a" {
		t.Fatalf("reloaded containment plan = %+v err=%v", reloadedPlan, err)
	}
	if _, err := pg.SetCrisisPlanContainment(ctx, other, plan.PlanID, "x", "y", "op-b", activatedAt); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant set containment err = %v, want ErrNoRows", err)
	}
	activeTraffic, err := pg.ListActiveCrisisTrafficBlocks(ctx, tenant)
	if err != nil || len(activeTraffic) != 2 || activeTraffic[0].CIDR != "198.51.100.0/24" || activeTraffic[1].CIDR != "203.0.113.9/32" {
		t.Fatalf("active traffic blocks = %+v err=%v", activeTraffic, err)
	}
	if otherTraffic, err := pg.ListActiveCrisisTrafficBlocks(ctx, other); err != nil || len(otherTraffic) != 0 {
		t.Fatalf("cross-tenant active traffic blocks = %+v err=%v", otherTraffic, err)
	}
	activePlan, err := pg.GetCrisisPlan(ctx, tenant, plan.PlanID)
	if err != nil || !activePlan.TrafficBlockingActive || len(activePlan.TrafficBlocks) != 2 ||
		activePlan.TrafficPolicyVersion != crisis.TrafficPolicyVersion(trafficRules) {
		t.Fatalf("active contained traffic plan = %+v err=%v", activePlan, err)
	}
	// Crisis portfolio SQL aggregation: tenant-scoped plan/action/service rollup
	// including SLA breaches computed from plan age and priority defaults.
	portfolioAt := plan.CreatedAt.Add(5 * time.Hour)
	portfolio, err := pg.CrisisPortfolio(ctx, tenant, portfolioAt)
	if err != nil {
		t.Fatalf("crisis portfolio: %v", err)
	}
	if portfolio.TenantID != tenant || !portfolio.GeneratedAt.Equal(portfolioAt) ||
		portfolio.Summary.PlansTotal != 1 || portfolio.Summary.PlansByStatus["active"] != 1 ||
		portfolio.Summary.PlansBySeverity["critical"] != 1 || portfolio.Summary.OpenPlans != 1 ||
		portfolio.Summary.ContainmentActivePlans != 1 || portfolio.Summary.OldestOpenPlanAgeSeconds != 18000 ||
		portfolio.Summary.ActionsTotal != 2 || portfolio.Summary.ActionsByStatus["blocked"] != 1 ||
		portfolio.Summary.ActionsByStatus["open"] != 1 || portfolio.Summary.ActionsByAutomation["auto"] != 2 ||
		portfolio.Summary.OpenActions != 2 || portfolio.Summary.BlockedActions != 1 ||
		portfolio.Summary.VerifiedActions != 0 || portfolio.Summary.SLABreachedActions != 1 ||
		portfolio.Summary.LinkedCases != 1 || portfolio.Summary.OpenLinkedCases != 1 ||
		portfolio.ServicesTruncated || len(portfolio.Services) != 1 {
		t.Fatalf("crisis portfolio = %+v", portfolio)
	}
	svc := portfolio.Services[0]
	if svc.BusinessService != "Payments" || svc.Criticality != "critical" || svc.Plans != 1 ||
		svc.OpenFindings != 2 || svc.CriticalFindings != 1 || svc.HighFindings != 1 ||
		svc.AssetsAffected != 1 || svc.ActionsTotal != 2 || svc.ActionsOpen != 2 ||
		svc.ActionsBlocked != 1 || svc.ActionsDone != 0 || svc.AutoActions != 2 ||
		svc.SLABreachedActions != 1 {
		t.Fatalf("crisis portfolio service = %+v", svc)
	}
	otherPortfolio, err := pg.CrisisPortfolio(ctx, other, portfolioAt)
	if err != nil || otherPortfolio.Summary.PlansTotal != 0 || otherPortfolio.Summary.ActionsTotal != 0 ||
		len(otherPortfolio.Services) != 0 || otherPortfolio.Summary.PlansByStatus["active"] != 0 {
		t.Fatalf("other tenant portfolio = %+v err=%v", otherPortfolio, err)
	}
	cleared, err := pg.SetCrisisPlanContainment(ctx, tenant, plan.PlanID, "", "", "", activatedAt.Add(time.Minute))
	if err != nil || cleared.ContainmentPolicyVersion != "" || cleared.PreviousPolicyVersion != "" ||
		cleared.ContainmentActivatedAt != nil || cleared.ContainmentActivatedBy != "" ||
		cleared.TrafficBlockingActive || len(cleared.TrafficBlocks) != 2 {
		t.Fatalf("cleared containment plan = %+v err=%v", cleared, err)
	}
	if activeTraffic, err := pg.ListActiveCrisisTrafficBlocks(ctx, tenant); err != nil || len(activeTraffic) != 0 {
		t.Fatalf("cleared active traffic blocks = %+v err=%v", activeTraffic, err)
	}

	// Migration lookup by command ID is tenant-scoped.
	if _, err := pg.InsertMigrationCommandWithApproval(ctx, &pb.MigrationCommand{
		CommandId: tenant + "-cmd", HostUuid: host, TargetService: "nginx", MigrationProfile: "hybrid",
		TargetKem: "ML-KEM-768", TargetSignature: "ML-DSA-65", ConfigPath: "/etc/nginx/nginx.conf",
		DryRun: false, IssuedAtUnix: now.Unix(),
	}, tenant, 1, "maker", "CHG-1"); err != nil {
		t.Fatalf("insert migration command: %v", err)
	}
	mig, err := pg.GetMigrationByCommandID(ctx, tenant, tenant+"-cmd")
	if err != nil || mig.CommandID != tenant+"-cmd" || mig.HostUUID != host || mig.DryRun || mig.State != int32(pb.MigrationStatePending) {
		t.Fatalf("get migration by command id = %+v err=%v", mig, err)
	}
	if _, err := pg.GetMigrationByCommandID(ctx, other, tenant+"-cmd"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant migration lookup err = %v, want ErrNoRows", err)
	}
	if _, err := pg.GetMigrationByCommandID(ctx, tenant, "missing-command"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing migration lookup err = %v, want ErrNoRows", err)
	}

	// Action verification metadata round-trip.
	verifiedAt := now.Add(4 * time.Minute)
	verifiedAction, err := pg.UpdateCrisisActionVerification(ctx, tenant, plan.PlanID, plan.Actions[1].ActionID,
		crisis.ActionStatusDone, "", "finding is remediated", "op-verify", verifiedAt)
	if err != nil {
		t.Fatalf("update action verification: %v", err)
	}
	if verifiedAction.Status != crisis.ActionStatusDone || verifiedAction.LastError != "" ||
		verifiedAction.VerificationNote != "finding is remediated" || verifiedAction.VerifiedBy != "op-verify" ||
		verifiedAction.VerifiedAt == nil || !verifiedAction.VerifiedAt.Equal(verifiedAt) {
		t.Fatalf("verified action = %+v", verifiedAction)
	}
	reloadedVerifiedPlan, err := pg.GetCrisisPlan(ctx, tenant, plan.PlanID)
	if err != nil || reloadedVerifiedPlan.Actions[1].VerificationNote != "finding is remediated" ||
		reloadedVerifiedPlan.Actions[1].VerifiedBy != "op-verify" || reloadedVerifiedPlan.Progress.Done != 1 {
		t.Fatalf("reloaded verified plan = %+v err=%v", reloadedVerifiedPlan, err)
	}
	if _, err := pg.UpdateCrisisActionVerification(ctx, tenant, plan.PlanID, "missing-action", crisis.ActionStatusDone, "", "x", "op", verifiedAt); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("update missing action verification err = %v, want ErrNoRows", err)
	}

	// Background verification lookup: plans with unverified/stale actions are due.
	if _, err := pg.UpdateCrisisActionVerification(ctx, tenant, plan.PlanID, plan.Actions[0].ActionID,
		crisis.ActionStatusInProgress, "", "pending", "op-verify", verifiedAt); err != nil {
		t.Fatalf("verify action 0: %v", err)
	}
	due, err := pg.ListCrisisPlansDueVerification(ctx, verifiedAt.Add(-time.Minute))
	if err != nil {
		t.Fatalf("list due verification: %v", err)
	}
	foundDue := false
	for _, ref := range due {
		if ref.PlanID == plan.PlanID {
			if ref.TenantID != tenant {
				t.Fatalf("due ref tenant = %q, want %q", ref.TenantID, tenant)
			}
			foundDue = true
		}
	}
	if foundDue {
		t.Fatal("freshly verified plan should not be due")
	}
	stale, err := pg.ListCrisisPlansDueVerification(ctx, verifiedAt.Add(time.Minute))
	if err != nil {
		t.Fatalf("list stale due verification: %v", err)
	}
	foundDue = false
	for _, ref := range stale {
		if ref.PlanID == plan.PlanID && ref.TenantID == tenant {
			foundDue = true
		}
	}
	if !foundDue {
		t.Fatalf("stale plan not due: %+v", stale)
	}

	// Tabletop drill snapshot history round-trip and tenant isolation.
	drillID := uuid.NewString()
	drillReport := json.RawMessage(`{"schema_version":"janus-crisis-drill-v1","drill_id":"` + drillID + `","persisted":true,"readiness":{"ready":false,"status":"gaps"}}`)
	drill := &CrisisDrill{
		DrillID: drillID, TenantID: tenant, Actor: "op-drill", Title: "Quarterly tabletop",
		ScenarioID: "qday_public_key", Ready: false, Status: "gaps", Score: 71,
		Passed: 5, Warnings: 2, Failed: 0, Report: drillReport, CreatedAt: now.Add(6 * time.Minute),
	}
	if err := pg.CreateCrisisDrill(ctx, drill); err != nil {
		t.Fatalf("create drill: %v", err)
	}
	drills, err := pg.ListCrisisDrills(ctx, tenant, 10)
	if err != nil || len(drills) != 1 || drills[0].DrillID != drillID || drills[0].Actor != "op-drill" ||
		drills[0].Title != "Quarterly tabletop" || drills[0].ScenarioID != "qday_public_key" ||
		drills[0].Ready || drills[0].Status != "gaps" || drills[0].Score != 71 || drills[0].Passed != 5 ||
		drills[0].Warnings != 2 || drills[0].Failed != 0 || len(drills[0].Report) != 0 || drills[0].CreatedAt.IsZero() {
		t.Fatalf("list drills = %+v err=%v", drills, err)
	}
	loadedDrill, err := pg.GetCrisisDrill(ctx, tenant, drillID)
	if err != nil || loadedDrill.DrillID != drillID || loadedDrill.TenantID != tenant ||
		string(loadedDrill.Report) == "" || !json.Valid(loadedDrill.Report) {
		t.Fatalf("loaded drill = %+v err=%v", loadedDrill, err)
	}
	var loadedReport map[string]any
	if err := json.Unmarshal(loadedDrill.Report, &loadedReport); err != nil || loadedReport["drill_id"] != drillID {
		t.Fatalf("loaded drill report = %s err=%v", string(loadedDrill.Report), err)
	}
	if _, err := pg.GetCrisisDrill(ctx, other, drillID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant drill err = %v, want ErrNoRows", err)
	}
	otherDrills, err := pg.ListCrisisDrills(ctx, other, 10)
	if err != nil || len(otherDrills) != 0 {
		t.Fatalf("other tenant drills = %+v err=%v", otherDrills, err)
	}

	// Automatic crisis trigger rules: CRUD, uniqueness, tenant isolation,
	// due-cooldown filtering and fired state round-trip.
	rule := &CrisisTriggerRule{
		TenantID: tenant, Name: "Q-Day auto", Enabled: true, ScenarioID: "qday_public_key",
		Title: "Auto Q-Day response", MinSeverity: 4, MinFindings: 2, AutoContain: true,
		CooldownMinutes: 30, CreatedBy: "op-rule",
	}
	if err := pg.UpsertCrisisTriggerRuleForTenant(ctx, tenant, rule); err != nil {
		t.Fatalf("create trigger rule: %v", err)
	}
	if rule.RuleID == "" || rule.CreatedAt.IsZero() || rule.UpdatedAt.IsZero() {
		t.Fatalf("created trigger rule = %+v", rule)
	}
	loadedRule, err := pg.GetCrisisTriggerRule(ctx, tenant, rule.RuleID)
	if err != nil || loadedRule.Name != "Q-Day auto" || !loadedRule.Enabled || loadedRule.ScenarioID != "qday_public_key" ||
		loadedRule.AffectedAlgorithms == nil || len(loadedRule.AffectedAlgorithms) != 0 || loadedRule.Title != "Auto Q-Day response" ||
		loadedRule.MinSeverity != 4 || loadedRule.MinFindings != 2 || !loadedRule.AutoContain ||
		loadedRule.CooldownMinutes != 30 || loadedRule.CreatedBy != "op-rule" ||
		loadedRule.LastTriggeredAt != nil || loadedRule.LastPlanID != "" {
		t.Fatalf("loaded trigger rule = %+v err=%v", loadedRule, err)
	}
	if _, err := pg.GetCrisisTriggerRule(ctx, other, rule.RuleID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant trigger get err = %v, want ErrNoRows", err)
	}
	crossCopy := *rule
	crossCopy.TenantID = other
	if err := pg.UpsertCrisisTriggerRuleForTenant(ctx, other, &crossCopy); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant trigger update err = %v, want ErrNoRows", err)
	}
	customRule := &CrisisTriggerRule{
		TenantID: tenant, Name: "Vendor custom", Enabled: true,
		AffectedAlgorithms: []string{"X-CUSTOM", "Y-VENDOR"}, MinSeverity: 5, MinFindings: 1,
		AutoContain: false, CooldownMinutes: 0, CreatedBy: "op-rule",
	}
	if err := pg.UpsertCrisisTriggerRuleForTenant(ctx, tenant, customRule); err != nil {
		t.Fatalf("create custom trigger rule: %v", err)
	}
	customLoaded, err := pg.GetCrisisTriggerRule(ctx, tenant, customRule.RuleID)
	if err != nil || customLoaded.ScenarioID != "" || len(customLoaded.AffectedAlgorithms) != 2 ||
		customLoaded.AffectedAlgorithms[0] != "X-CUSTOM" || customLoaded.AffectedAlgorithms[1] != "Y-VENDOR" {
		t.Fatalf("custom trigger rule = %+v err=%v", customLoaded, err)
	}
	dupRule := &CrisisTriggerRule{
		TenantID: tenant, Name: "Q-Day auto", Enabled: true, ScenarioID: "rsa_broken",
		MinSeverity: 5, MinFindings: 1, CooldownMinutes: 60, CreatedBy: "op-rule",
	}
	if err := pg.UpsertCrisisTriggerRuleForTenant(ctx, tenant, dupRule); err == nil {
		t.Fatal("duplicate trigger rule name should fail")
	}
	rules, err := pg.ListCrisisTriggerRules(ctx, tenant)
	if err != nil || len(rules) != 2 {
		t.Fatalf("list trigger rules = %+v err=%v", rules, err)
	}
	otherRules, err := pg.ListCrisisTriggerRules(ctx, other)
	if err != nil || len(otherRules) != 0 {
		t.Fatalf("other tenant trigger rules = %+v err=%v", otherRules, err)
	}
	dueRules, err := pg.ListDueCrisisTriggerRules(ctx, now.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("list due trigger rules: %v", err)
	}
	foundDueRule, foundDueCustom := false, false
	for _, r := range dueRules {
		if r.RuleID == rule.RuleID && r.TenantID == tenant {
			foundDueRule = true
		}
		if r.RuleID == customRule.RuleID && r.TenantID == tenant {
			foundDueCustom = true
		}
	}
	if !foundDueRule || !foundDueCustom {
		t.Fatalf("never-fired rules should be due: %+v", dueRules)
	}
	if err := pg.MarkCrisisTriggerFired(ctx, tenant, rule.RuleID, plan.PlanID, now); err != nil {
		t.Fatalf("mark trigger fired: %v", err)
	}
	firedRule, err := pg.GetCrisisTriggerRule(ctx, tenant, rule.RuleID)
	if err != nil || firedRule.LastTriggeredAt == nil || !firedRule.LastTriggeredAt.Equal(now) || firedRule.LastPlanID != plan.PlanID {
		t.Fatalf("fired trigger rule = %+v err=%v", firedRule, err)
	}
	if err := pg.MarkCrisisTriggerFired(ctx, other, rule.RuleID, plan.PlanID, now); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant mark fired err = %v, want ErrNoRows", err)
	}
	dueAfter, err := pg.ListDueCrisisTriggerRules(ctx, now.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("list due trigger rules after fire: %v", err)
	}
	foundCustomAfter := false
	for _, r := range dueAfter {
		if r.RuleID == rule.RuleID {
			t.Fatalf("fired rule should respect cooldown: %+v", r)
		}
		if r.RuleID == customRule.RuleID {
			foundCustomAfter = true
		}
	}
	if !foundCustomAfter {
		t.Fatalf("zero-cooldown rule should remain due after another rule fires: %+v", dueAfter)
	}
	dueLater, err := pg.ListDueCrisisTriggerRules(ctx, now.Add(31*time.Minute))
	if err != nil {
		t.Fatalf("list due trigger rules later: %v", err)
	}
	foundLater := false
	for _, r := range dueLater {
		if r.RuleID == rule.RuleID {
			foundLater = true
		}
	}
	if !foundLater {
		t.Fatalf("rule with elapsed cooldown not due: %+v", dueLater)
	}
	if deleted, err := pg.DeleteCrisisTriggerRule(ctx, other, customRule.RuleID); err != nil || deleted {
		t.Fatalf("cross-tenant delete = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteCrisisTriggerRule(ctx, tenant, customRule.RuleID); err != nil || !deleted {
		t.Fatalf("delete custom rule = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteCrisisTriggerRule(ctx, tenant, customRule.RuleID); err != nil || deleted {
		t.Fatalf("second delete custom rule = %v err=%v", deleted, err)
	}

	// Bidirectional ITSM sync: resolved SOC case marks linked crisis action done
	// and auto-resolves the plan; reopened case reopens action and plan.
	syncCase, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Crisis ticket sync", Status: "in_progress", Priority: "high",
		Queue: "incident", FindingIDs: []string{}, CreatedBy: "op-a", UpdatedBy: "op-a",
	})
	if err != nil {
		t.Fatalf("create sync case: %v", err)
	}
	if _, err := pg.UpdateCrisisPlanStatus(ctx, tenant, plan.PlanID, crisis.PlanStatusActive, now.Add(7*time.Minute)); err != nil {
		t.Fatalf("ensure active plan for sync: %v", err)
	}
	for i := 0; i < len(plan.Actions)-1; i++ {
		if _, err := pg.UpdateCrisisAction(ctx, tenant, plan.PlanID, plan.Actions[i].ActionID, crisis.ActionStatusDone, "", "", ""); err != nil {
			t.Fatalf("mark action %d done: %v", i, err)
		}
	}
	lastActionID := plan.Actions[len(plan.Actions)-1].ActionID
	if _, err := pg.UpdateCrisisAction(ctx, tenant, plan.PlanID, lastActionID, crisis.ActionStatusInProgress, "", syncCase.CaseID, ""); err != nil {
		t.Fatalf("link last action to case: %v", err)
	}
	syncAt := now.Add(8 * time.Minute)
	syncRes, err := pg.SyncCrisisActionsFromCase(ctx, tenant, syncCase.CaseID, "resolved", "linked SOC case resolved via jira ticket SEC-9", "itsm:jira", syncAt)
	if err != nil || syncRes.ActionsUpdated != 1 || len(syncRes.PlanIDs) != 1 || syncRes.PlanIDs[0] != plan.PlanID ||
		len(syncRes.AutoResolvedPlans) != 1 || syncRes.AutoResolvedPlans[0] != plan.PlanID || len(syncRes.ReopenedPlans) != 0 {
		t.Fatalf("resolved crisis sync = %+v err=%v", syncRes, err)
	}
	if otherRes, err := pg.SyncCrisisActionsFromCase(ctx, other, syncCase.CaseID, "resolved", "x", "itsm:jira", syncAt); err != nil || otherRes.ActionsUpdated != 0 || len(otherRes.PlanIDs) != 0 {
		t.Fatalf("cross-tenant crisis sync = %+v err=%v", otherRes, err)
	}
	syncedPlan, err := pg.GetCrisisPlan(ctx, tenant, plan.PlanID)
	if err != nil || syncedPlan.Status != crisis.PlanStatusResolved || syncedPlan.ResolvedAt == nil || syncedPlan.Progress.Done != 2 {
		t.Fatalf("resolved synced plan = %+v err=%v", syncedPlan, err)
	}
	var syncedAction crisis.Action
	for _, action := range syncedPlan.Actions {
		if action.ActionID == lastActionID {
			syncedAction = action
		}
	}
	if syncedAction.Status != crisis.ActionStatusDone || syncedAction.LastError != "" ||
		syncedAction.VerifiedBy != "itsm:jira" || syncedAction.VerifiedAt == nil ||
		syncedAction.VerificationNote != "linked SOC case resolved via jira ticket SEC-9" {
		t.Fatalf("resolved synced action = %+v", syncedAction)
	}
	reopenRes, err := pg.SyncCrisisActionsFromCase(ctx, tenant, syncCase.CaseID, "in_progress", "linked SOC case reopened via jira ticket SEC-9", "itsm:jira", syncAt.Add(time.Minute))
	if err != nil || reopenRes.ActionsUpdated != 1 || len(reopenRes.PlanIDs) != 1 || reopenRes.PlanIDs[0] != plan.PlanID ||
		len(reopenRes.ReopenedPlans) != 1 || reopenRes.ReopenedPlans[0] != plan.PlanID || len(reopenRes.AutoResolvedPlans) != 0 {
		t.Fatalf("reopened crisis sync = %+v err=%v", reopenRes, err)
	}
	reopenedPlan, err := pg.GetCrisisPlan(ctx, tenant, plan.PlanID)
	if err != nil || reopenedPlan.Status != crisis.PlanStatusActive || reopenedPlan.ResolvedAt != nil || reopenedPlan.Progress.Open != 1 {
		t.Fatalf("reopened synced plan = %+v err=%v", reopenedPlan, err)
	}
	for _, action := range reopenedPlan.Actions {
		if action.ActionID == lastActionID {
			syncedAction = action
		}
	}
	if syncedAction.Status != crisis.ActionStatusOpen || syncedAction.VerifiedBy != "itsm:jira" ||
		syncedAction.VerificationNote != "linked SOC case reopened via jira ticket SEC-9" {
		t.Fatalf("reopened synced action = %+v", syncedAction)
	}

	// Crisis narrative snapshots: create/list/get/review isolation and errors.
	narrativeID := uuid.NewString()
	narrativeReport := json.RawMessage(`{"schema_version":"janus-crisis-narrative-v1","narrative_id":"` + narrativeID + `","plan_id":"` + plan.PlanID + `","review_status":"pending_review"}`)
	narrative := &CrisisNarrativeRecord{
		NarrativeID: narrativeID, TenantID: tenant, PlanID: plan.PlanID, CreatedBy: "op-a",
		Source: "deterministic_fallback", Audience: "technical", ReviewStatus: "pending_review", Report: narrativeReport,
		CreatedAt: now.Add(9 * time.Minute),
	}
	if err := pg.CreateCrisisNarrative(ctx, narrative); err != nil {
		t.Fatalf("create crisis narrative: %v", err)
	}
	if narrative.NarrativeID != narrativeID || narrative.ReviewStatus != "pending_review" || len(narrative.Report) != 0 {
		t.Fatalf("created narrative = %+v", narrative)
	}
	narrativeList, err := pg.ListCrisisNarratives(ctx, tenant, plan.PlanID, 10)
	if err != nil || len(narrativeList) != 1 || narrativeList[0].NarrativeID != narrativeID ||
		narrativeList[0].CreatedBy != "op-a" || narrativeList[0].Source != "deterministic_fallback" ||
		narrativeList[0].Audience != "technical" || narrativeList[0].EditCount != 0 ||
		narrativeList[0].ReviewStatus != "pending_review" || len(narrativeList[0].Report) != 0 ||
		narrativeList[0].CreatedAt.IsZero() {
		t.Fatalf("list crisis narratives = %+v err=%v", narrativeList, err)
	}
	loadedNarrative, err := pg.GetCrisisNarrative(ctx, tenant, narrativeID)
	var loadedNarrativeReport map[string]any
	if err != nil || loadedNarrative.PlanID != plan.PlanID || loadedNarrative.CreatedBy != "op-a" ||
		loadedNarrative.Audience != "technical" || loadedNarrative.ReviewStatus != "pending_review" || !json.Valid(loadedNarrative.Report) ||
		json.Unmarshal(loadedNarrative.Report, &loadedNarrativeReport) != nil ||
		loadedNarrativeReport["narrative_id"] != narrativeID || loadedNarrativeReport["plan_id"] != plan.PlanID {
		t.Fatalf("loaded crisis narrative = %+v report=%s err=%v", loadedNarrative, string(loadedNarrative.Report), err)
	}
	if _, err := pg.GetCrisisNarrative(ctx, other, narrativeID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant narrative get err = %v, want ErrNoRows", err)
	}
	if otherList, err := pg.ListCrisisNarratives(ctx, other, plan.PlanID, 10); err != nil || len(otherList) != 0 {
		t.Fatalf("cross-tenant narrative list = %+v err=%v", otherList, err)
	}
	if _, err := pg.ReviewCrisisNarrative(ctx, tenant, narrativeID, "maybe", "", "op-b", now); err == nil {
		t.Fatal("invalid narrative review decision should fail")
	}
	if _, err := pg.ReviewCrisisNarrative(ctx, other, narrativeID, "approved", "", "op-b", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant narrative review err = %v, want ErrNoRows", err)
	}
	reviewedAt := now.Add(10 * time.Minute)
	reviewedNarrative, err := pg.ReviewCrisisNarrative(ctx, tenant, narrativeID, "approved", "Reviewed by commander", "op-b", reviewedAt)
	if err != nil || reviewedNarrative.ReviewStatus != "approved" || reviewedNarrative.ReviewNote != "Reviewed by commander" ||
		reviewedNarrative.ReviewedBy != "op-b" || reviewedNarrative.ReviewedAt == nil || !reviewedNarrative.ReviewedAt.Equal(reviewedAt) {
		t.Fatalf("reviewed narrative = %+v err=%v", reviewedNarrative, err)
	}
	reloadedNarrative, err := pg.GetCrisisNarrative(ctx, tenant, narrativeID)
	if err != nil || reloadedNarrative.ReviewStatus != "approved" || reloadedNarrative.ReviewNote != "Reviewed by commander" ||
		reloadedNarrative.ReviewedBy != "op-b" || reloadedNarrative.ReviewedAt == nil || len(reloadedNarrative.Report) == 0 {
		t.Fatalf("reloaded reviewed narrative = %+v err=%v", reloadedNarrative, err)
	}
	// Manual edit stores a revision snapshot and resets reviewer sign-off.
	editReport := json.RawMessage(`{"schema_version":"janus-crisis-narrative-v1","narrative_id":"` + narrativeID + `","plan_id":"` + plan.PlanID + `","audience":"technical","executive_summary":"Edited summary","key_risks":["Edited risk"],"recommended_next_steps":["Edited step"],"citations":["plan:` + plan.PlanID + `"],"review_status":"pending_review","edited":true,"edit_count":1}`)
	editAt := now.Add(11 * time.Minute)
	editedNarrative, err := pg.EditCrisisNarrative(ctx, tenant, narrativeID, editReport, "op-c", "manual clarification", editAt)
	if err != nil || editedNarrative.EditCount != 1 || editedNarrative.EditedBy != "op-c" || editedNarrative.EditedAt == nil ||
		!editedNarrative.EditedAt.Equal(editAt) || editedNarrative.ReviewStatus != "pending_review" ||
		editedNarrative.ReviewNote != "" || editedNarrative.ReviewedBy != "" || editedNarrative.ReviewedAt != nil ||
		editedNarrative.Audience != "technical" || !json.Valid(editedNarrative.Report) {
		t.Fatalf("edited narrative = %+v err=%v", editedNarrative, err)
	}
	if _, err := pg.EditCrisisNarrative(ctx, other, narrativeID, editReport, "op-c", "", editAt); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant narrative edit err = %v, want ErrNoRows", err)
	}
	revisions, err := pg.ListCrisisNarrativeRevisions(ctx, tenant, narrativeID, 10)
	if err != nil || len(revisions) != 1 || revisions[0].RevisionNumber != 1 || revisions[0].EditedBy != "op-c" ||
		revisions[0].EditNote != "manual clarification" || !json.Valid(revisions[0].Report) || revisions[0].CreatedAt.IsZero() {
		t.Fatalf("narrative revisions = %+v err=%v", revisions, err)
	}
	if otherRevisions, err := pg.ListCrisisNarrativeRevisions(ctx, other, narrativeID, 10); err != nil || len(otherRevisions) != 0 {
		t.Fatalf("cross-tenant narrative revisions = %+v err=%v", otherRevisions, err)
	}

	// DSAR export includes crisis plans/actions/drills/trigger rules/narratives; purge removes them.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export tenant data: %v", err)
	}
	var exportedPlans, exportedActions []map[string]any
	if err := json.Unmarshal(exp.CrisisPlans, &exportedPlans); err != nil || len(exportedPlans) != 1 {
		t.Fatalf("exported crisis plans = %s err=%v", string(exp.CrisisPlans), err)
	}
	if err := json.Unmarshal(exp.CrisisActions, &exportedActions); err != nil || len(exportedActions) != 2 {
		t.Fatalf("exported crisis actions = %s err=%v", string(exp.CrisisActions), err)
	}
	var exportedDrills []map[string]any
	if err := json.Unmarshal(exp.CrisisDrills, &exportedDrills); err != nil || len(exportedDrills) != 1 || exportedDrills[0]["drill_id"] != drillID {
		t.Fatalf("exported crisis drills = %s err=%v", string(exp.CrisisDrills), err)
	}
	var exportedRules []map[string]any
	if err := json.Unmarshal(exp.CrisisTriggerRules, &exportedRules); err != nil || len(exportedRules) != 1 || exportedRules[0]["rule_id"] != rule.RuleID {
		t.Fatalf("exported crisis trigger rules = %s err=%v", string(exp.CrisisTriggerRules), err)
	}
	var exportedNarratives []map[string]any
	if err := json.Unmarshal(exp.CrisisNarratives, &exportedNarratives); err != nil || len(exportedNarratives) != 1 ||
		exportedNarratives[0]["narrative_id"] != narrativeID || exportedNarratives[0]["audience"] != "technical" ||
		exportedNarratives[0]["edited_by"] != "op-c" {
		t.Fatalf("exported crisis narratives = %s err=%v", string(exp.CrisisNarratives), err)
	}
	var exportedRevisions []map[string]any
	if err := json.Unmarshal(exp.CrisisNarrativeRevisions, &exportedRevisions); err != nil || len(exportedRevisions) != 1 ||
		exportedRevisions[0]["narrative_id"] != narrativeID || exportedRevisions[0]["edit_note"] != "manual clarification" {
		t.Fatalf("exported crisis narrative revisions = %s err=%v", string(exp.CrisisNarrativeRevisions), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("purge tenant data: %v", err)
	}
	if counts["crisis_actions"] != 2 || counts["crisis_plans"] != 1 || counts["crisis_drills"] != 1 || counts["crisis_trigger_rules"] != 1 ||
		counts["crisis_narratives"] != 1 || counts["crisis_narrative_revisions"] != 1 {
		t.Fatalf("purge crisis counts = %+v", counts)
	}
	if _, err := pg.GetCrisisPlan(ctx, tenant, plan.PlanID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("plan after purge err = %v, want ErrNoRows", err)
	}
	if _, err := pg.GetCrisisDrill(ctx, tenant, drillID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("drill after purge err = %v, want ErrNoRows", err)
	}
	if _, err := pg.GetCrisisTriggerRule(ctx, tenant, rule.RuleID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("trigger rule after purge err = %v, want ErrNoRows", err)
	}
	if _, err := pg.GetCrisisNarrative(ctx, tenant, narrativeID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("narrative after purge err = %v, want ErrNoRows", err)
	}
}
