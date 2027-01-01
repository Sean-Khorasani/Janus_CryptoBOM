package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Live-DB check for schema 79 scheduled policy activation and worker claims.
func TestPolicyScheduleStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("policy-schedule-live-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_policy_state WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id=$1`, tenant)
	})
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: "Policy Schedule Live"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	effectiveAt := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	if err := pg.SetTenantPolicySchedule(ctx, tenant, "cnsa-2.0", effectiveAt, "alice"); err != nil {
		t.Fatalf("schedule: %v", err)
	}
	state, err := pg.GetTenantPolicyState(ctx, tenant)
	if err != nil || state.ScheduledVersion != "cnsa-2.0" || state.ScheduledEffectiveAt == nil ||
		!state.ScheduledEffectiveAt.Equal(effectiveAt) || state.ScheduledBy != "alice" || state.ActiveVersion != "" {
		t.Fatalf("scheduled state = %+v err=%v", state, err)
	}
	applied, err := pg.ApplyDueTenantPolicySchedules(ctx, time.Now().UTC())
	if err != nil || len(applied) != 0 {
		t.Fatalf("premature apply = %+v err=%v", applied, err)
	}
	applied, err = pg.ApplyDueTenantPolicySchedules(ctx, effectiveAt.Add(time.Second))
	if err != nil || len(applied) != 1 || applied[0].TenantID != tenant ||
		applied[0].ActiveVersion != "cnsa-2.0" || applied[0].UpdatedBy != "alice" {
		t.Fatalf("due apply = %+v err=%v", applied, err)
	}
	state, err = pg.GetTenantPolicyState(ctx, tenant)
	if err != nil || state.ActiveVersion != "cnsa-2.0" || state.ScheduledVersion != "" ||
		state.ScheduledEffectiveAt != nil || state.ScheduledBy != "" {
		t.Fatalf("post-apply state = %+v err=%v", state, err)
	}
	// Re-applying does not duplicate; immediate activation replaces schedule.
	if applied, err := pg.ApplyDueTenantPolicySchedules(ctx, effectiveAt.Add(time.Hour)); err != nil || len(applied) != 0 {
		t.Fatalf("repeat apply = %+v err=%v", applied, err)
	}
	if err := pg.SetTenantPolicySchedule(ctx, tenant, "tenant-custom", effectiveAt.Add(time.Hour), "bob"); err != nil {
		t.Fatalf("schedule 2: %v", err)
	}
	if err := pg.SetTenantPolicyState(ctx, tenant, "nist-pqc-2026.1", "carol"); err != nil {
		t.Fatalf("immediate activate: %v", err)
	}
	state, err = pg.GetTenantPolicyState(ctx, tenant)
	if err != nil || state.ActiveVersion != "nist-pqc-2026.1" || state.ScheduledVersion != "" || state.ScheduledEffectiveAt != nil {
		t.Fatalf("cleared schedule state = %+v err=%v", state, err)
	}
}
