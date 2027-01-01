package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Live-DB check for schema 105 case SLA policies, per-priority escalation
// cooldown in ClaimOverdueSOCCases, tenant isolation and DSAR export/purge.
func TestCaseSLAPoliciesStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("casesla-live-%d", suffix)
	other := fmt.Sprintf("casesla-other-%d", suffix)
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM case_sla_policies WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	if list, err := pg.ListCaseSLAPolicies(ctx, tenant); err != nil || len(list) != 0 {
		t.Fatalf("initial policies = %+v err=%v", list, err)
	}
	if _, err := pg.GetCaseSLAPolicy(ctx, tenant, "high"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing policy err = %v, want ErrNoRows", err)
	}
	saved, err := pg.UpsertCaseSLAPolicy(ctx, &CaseSLAPolicy{
		TenantID: tenant, Priority: "high", ResolutionHours: 24,
		EscalationCooldownMinutes: 60, UpdatedBy: "admin",
	})
	if err != nil || saved.Priority != "high" || saved.ResolutionHours != 24 ||
		saved.EscalationCooldownMinutes != 60 || saved.UpdatedBy != "admin" || saved.UpdatedAt == nil {
		t.Fatalf("upsert high policy = %+v err=%v", saved, err)
	}
	saved, err = pg.UpsertCaseSLAPolicy(ctx, &CaseSLAPolicy{
		TenantID: tenant, Priority: "high", ResolutionHours: 12,
		EscalationCooldownMinutes: 15, UpdatedBy: "admin2",
	})
	if err != nil || saved.ResolutionHours != 12 || saved.EscalationCooldownMinutes != 15 || saved.UpdatedBy != "admin2" {
		t.Fatalf("update high policy = %+v err=%v", saved, err)
	}
	if _, err := pg.UpsertCaseSLAPolicy(ctx, &CaseSLAPolicy{
		TenantID: tenant, Priority: "low", ResolutionHours: 48,
		EscalationCooldownMinutes: 240, UpdatedBy: "admin",
	}); err != nil {
		t.Fatalf("upsert low policy: %v", err)
	}
	list, err := pg.ListCaseSLAPolicies(ctx, tenant)
	if err != nil || len(list) != 2 {
		t.Fatalf("listed policies = %+v err=%v", list, err)
	}
	byPriority := map[string]CaseSLAPolicy{}
	for _, p := range list {
		byPriority[p.Priority] = p
	}
	if byPriority["high"].ResolutionHours != 12 || byPriority["high"].EscalationCooldownMinutes != 15 ||
		byPriority["low"].ResolutionHours != 48 || byPriority["low"].EscalationCooldownMinutes != 240 {
		t.Fatalf("listed policy map = %+v", byPriority)
	}
	if _, err := pg.GetCaseSLAPolicy(ctx, other, "high"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant policy err = %v, want ErrNoRows", err)
	}

	// Per-priority cooldown escalations.
	now := time.Now().UTC()
	past := now.Add(-2 * time.Hour)
	mkCase := func(title, priority string, escalatedAgo time.Duration) *SOCCase {
		t.Helper()
		c, err := pg.CreateSOCCase(ctx, &SOCCase{
			TenantID: tenant, Title: title, Status: "in_progress", Priority: priority,
			Queue: "triage", DueAt: &past, FindingIDs: []string{},
			CreatedBy: "alice", UpdatedBy: "alice",
		})
		if err != nil {
			t.Fatalf("create case %s: %v", title, err)
		}
		if escalatedAgo > 0 {
			if _, err := pg.pool.Exec(ctx,
				`UPDATE soc_cases SET escalated_at=$2, escalation_count=1 WHERE case_id::text=$1`,
				c.CaseID, now.Add(-escalatedAgo)); err != nil {
				t.Fatalf("seed escalation %s: %v", title, err)
			}
		}
		return c
	}
	highOld := mkCase("High old", "high", 30*time.Minute)
	highRecent := mkCase("High recent", "high", 5*time.Minute)
	lowRecent := mkCase("Low recent", "low", 10*time.Minute)
	highNew := mkCase("High new", "high", 0)
	claimed, err := pg.ClaimOverdueSOCCases(ctx, now, now.Add(-4*time.Hour), 10)
	if err != nil || len(claimed) != 2 {
		t.Fatalf("policy cooldown claim = %+v err=%v", claimed, err)
	}
	claimedIDs := map[string]bool{}
	for _, c := range claimed {
		claimedIDs[c.CaseID] = true
	}
	if !claimedIDs[highOld.CaseID] || !claimedIDs[highNew.CaseID] ||
		claimedIDs[highRecent.CaseID] || claimedIDs[lowRecent.CaseID] {
		t.Fatalf("claimed IDs = %+v", claimedIDs)
	}
	// Lowering the low-priority cooldown to 5 minutes makes the 10-minute-old
	// escalation eligible while the high-priority 15-minute policy still holds.
	if _, err := pg.UpsertCaseSLAPolicy(ctx, &CaseSLAPolicy{
		TenantID: tenant, Priority: "low", ResolutionHours: 48,
		EscalationCooldownMinutes: 5, UpdatedBy: "admin",
	}); err != nil {
		t.Fatalf("update low cooldown: %v", err)
	}
	claimed, err = pg.ClaimOverdueSOCCases(ctx, now, now.Add(-4*time.Hour), 10)
	if err != nil || len(claimed) != 1 || claimed[0].CaseID != lowRecent.CaseID {
		t.Fatalf("low cooldown claim = %+v err=%v", claimed, err)
	}

	// Other tenant policy and DSAR export/purge.
	if _, err := pg.UpsertCaseSLAPolicy(ctx, &CaseSLAPolicy{
		TenantID: other, Priority: "critical", ResolutionHours: 4,
		EscalationCooldownMinutes: 30, UpdatedBy: "other-admin",
	}); err != nil {
		t.Fatalf("other tenant policy: %v", err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.CaseSLAPolicies, &exported); err != nil || len(exported) != 2 {
		t.Fatalf("exported case SLA policies = %s err=%v", string(exp.CaseSLAPolicies), err)
	}
	if exported[0]["priority"] != "high" || exported[0]["escalation_cooldown_minutes"] != float64(15) {
		t.Fatalf("exported high policy = %+v", exported[0])
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["case_sla_policies"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if list, err := pg.ListCaseSLAPolicies(ctx, tenant); err != nil || len(list) != 0 {
		t.Fatalf("policies after purge = %+v err=%v", list, err)
	}
	if remaining, err := pg.GetCaseSLAPolicy(ctx, other, "critical"); err != nil || remaining.ResolutionHours != 4 {
		t.Fatalf("other tenant policy after purge = %+v err=%v", remaining, err)
	}
	if deleted, err := pg.DeleteCaseSLAPolicy(ctx, other, "critical"); err != nil || !deleted {
		t.Fatalf("delete other policy = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteCaseSLAPolicy(ctx, other, "critical"); err != nil || deleted {
		t.Fatalf("second delete other policy = %v err=%v", deleted, err)
	}
}
