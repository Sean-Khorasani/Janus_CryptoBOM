package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/crisis"
)

func TestCrisisResponseMetricsLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "cm-live-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM case_sla_policies WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM crisis_plans WHERE tenant_id=$1`, tenant)
	})

	old := time.Now().UTC().Add(-2 * time.Hour)
	active := &crisis.Plan{
		PlanID: uuid.NewString(), TenantID: tenant, Title: "Active crisis", ScenarioID: "qday_public_key",
		Severity: "critical", Status: crisis.PlanStatusActive, CreatedAt: old, CreatedBy: "op-a",
		BusinessServices: []crisis.BusinessService{
			{BusinessService: "Payments", PriorityRank: 1, PriorityLevel: "P0", Criticality: "critical"},
			{BusinessService: "Internal", PriorityRank: 2, PriorityLevel: "P2", Criticality: "medium"},
		},
		Actions: []crisis.Action{
			{ActionID: uuid.NewString(), FindingID: "f1", Automation: "auto", Status: crisis.ActionStatusOpen,
				HostUUID: "h1", BusinessService: "Payments", PriorityRank: 1, PriorityLevel: "P0"},
			{ActionID: uuid.NewString(), FindingID: "f2", Automation: "manual", Status: crisis.ActionStatusOpen,
				HostUUID: "h2", BusinessService: "Payments", PriorityRank: 2, PriorityLevel: "P1", CaseID: "case-1"},
			{ActionID: uuid.NewString(), FindingID: "f3", Automation: "auto", Status: crisis.ActionStatusOpen,
				HostUUID: "h3", BusinessService: "Internal", PriorityRank: 3, PriorityLevel: "P2", CommandID: "cmd-1"},
			{ActionID: uuid.NewString(), FindingID: "f4", Automation: "auto", Status: crisis.ActionStatusDone,
				HostUUID: "h4", BusinessService: "Internal", PriorityRank: 4, PriorityLevel: "P3"},
		},
	}
	if err := pg.CreateCrisisPlan(ctx, active); err != nil {
		t.Fatalf("create active plan: %v", err)
	}
	if _, err := pg.SetCrisisPlanContainment(ctx, tenant, active.PlanID, "crisis-x", "base", "op-a", time.Now().UTC()); err != nil {
		t.Fatalf("set containment: %v", err)
	}
	resolved := &crisis.Plan{
		PlanID: uuid.NewString(), TenantID: tenant, Title: "Resolved crisis", ScenarioID: "qday_public_key",
		Severity: "high", Status: crisis.PlanStatusResolved,
		BusinessServices: []crisis.BusinessService{
			{BusinessService: "Payments", PriorityRank: 1, PriorityLevel: "P0", Criticality: "critical"},
		},
	}
	if err := pg.CreateCrisisPlan(ctx, resolved); err != nil {
		t.Fatalf("create resolved plan: %v", err)
	}
	if _, err := pg.UpsertCaseSLAPolicy(ctx, &CaseSLAPolicy{
		TenantID: tenant, Priority: "critical", ResolutionHours: 1, EscalationCooldownMinutes: 60, UpdatedBy: "tester",
	}); err != nil {
		t.Fatalf("upsert SLA policy: %v", err)
	}

	metrics, err := pg.CrisisResponseMetrics(ctx)
	if err != nil {
		t.Fatalf("crisis metrics: %v", err)
	}
	var got *CrisisTenantMetrics
	for i := range metrics {
		if metrics[i].TenantID == tenant {
			got = &metrics[i]
			break
		}
	}
	if got == nil {
		t.Fatalf("tenant %s missing from crisis metrics: %+v", tenant, metrics)
	}
	if got.PlansByStatus["active"] != 1 || got.PlansByStatus["resolved"] != 1 ||
		got.ActionsByStatus["open"] != 3 || got.ActionsByStatus["done"] != 1 ||
		got.ContainmentActive != 1 || got.AutoActionsPendingCommand != 1 ||
		got.PendingLinkedCases != 1 || got.CriticalBusinessServicesAffected != 1 ||
		got.OldestOpenPlanAgeSeconds < 7000 || got.OldestOpenPlanAgeSeconds > 7500 ||
		got.SLABreachedActions != 1 {
		t.Fatalf("crisis metrics = %+v", *got)
	}
}
