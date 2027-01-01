package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for the migration command status dashboard aggregation:
// tenant scoping, state/delivery/approval counters, in-flight/stalled rows
// and recent failures.
func TestMigrationCommandDashboardLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("migstatus-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("migstatus-other-%d", time.Now().UnixNano())
	host := tenant + "-host"
	otherHost := other + "-host"
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM migration_transactions WHERE host_uuid IN ($1,$2)`, host, otherHost)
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
			HostUuid: item.host, Hostname: "dash-" + item.host, OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
		}, "127.0.0.1", item.tenantID); err != nil {
			t.Fatalf("upsert agent %s: %v", item.host, err)
		}
	}

	now := time.Now().UTC().Truncate(time.Second)
	cutoff := now.Add(-time.Duration(MigrationStalledAfterSeconds) * time.Second)
	mkCmd := func(id, targetHost string, dry bool, issued time.Time) *pb.MigrationCommand {
		return &pb.MigrationCommand{
			CommandId: id, HostUuid: targetHost, TargetService: "nginx", MigrationProfile: "pqc",
			TargetKem: "ML-KEM-768", TargetSignature: "ML-DSA-65", ConfigPath: "/etc/nginx/nginx.conf",
			DryRun: dry, IssuedAtUnix: issued.Unix(),
		}
	}
	insert := func(id, targetHost string, dry bool, required int, ticket string, issued time.Time) {
		t.Helper()
		if _, err := pg.InsertMigrationCommandWithApproval(ctx, mkCmd(id, targetHost, dry, issued), tenant, required, "maker", ticket); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	update := func(id string, state int32, delivery, approval, lastErr string, updated time.Time) {
		t.Helper()
		if _, err := pg.pool.Exec(ctx, `UPDATE migration_transactions
SET state=$2, delivery_status=$3, approval_status=$4, last_error=$5, updated_at=$6
WHERE command_id=$1`, id, state, delivery, approval, lastErr, updated); err != nil {
			t.Fatalf("update %s: %v", id, err)
		}
	}

	// One dry-run command (counted only in total/dry_run).
	insert(tenant+"-dry", host, true, 0, "", now.Add(-10*time.Minute))
	// Seven active commands covering states, delivery and approval statuses.
	insert(tenant+"-queued", host, false, 0, "CHG-Q", now.Add(-20*time.Minute))
	update(tenant+"-queued", int32(pb.MigrationStatePending), "queued", "", "", now.Add(-4*time.Minute))
	insert(tenant+"-approval", host, false, 2, "CHG-P", now.Add(-15*time.Minute))
	update(tenant+"-approval", int32(pb.MigrationStatePending), "pending_approval", "pending", "", now.Add(-3*time.Minute))
	insert(tenant+"-applying", host, false, 0, "CHG-A", now.Add(-2*time.Hour))
	update(tenant+"-applying", int32(pb.MigrationStateApplying), "delivering", "", "", now.Add(-30*time.Minute))
	insert(tenant+"-validating", host, false, 0, "", now.Add(-time.Hour))
	update(tenant+"-validating", int32(pb.MigrationStateValidating), "delivering", "", "", now.Add(-5*time.Minute))
	insert(tenant+"-succeeded", host, false, 0, "", now.Add(-25*time.Minute))
	update(tenant+"-succeeded", int32(pb.MigrationStateSucceeded), "delivered", "", "", now.Add(-2*time.Minute))
	insert(tenant+"-failed", host, false, 0, "CHG-F", now.Add(-20*time.Minute))
	update(tenant+"-failed", int32(pb.MigrationStateFailed), "delivered", "", "reload failed", now.Add(-time.Minute))
	insert(tenant+"-rejected", host, false, 2, "CHG-R", now.Add(-12*time.Minute))
	update(tenant+"-rejected", int32(pb.MigrationStatePending), "rejected", "rejected", "", now.Add(-2*time.Minute))

	// Other tenant gets one active queued command to verify isolation.
	if _, err := pg.InsertMigrationCommandWithApproval(ctx, mkCmd(other+"-cmd", otherHost, false, now), other, 0, "maker-other", ""); err != nil {
		t.Fatalf("insert other: %v", err)
	}

	d, err := pg.GetMigrationCommandDashboard(ctx, tenant, now)
	if err != nil {
		t.Fatalf("dashboard: %v", err)
	}
	if d.TenantID != tenant || !d.GeneratedAt.Equal(now) || d.StalledAfterSeconds != MigrationStalledAfterSeconds {
		t.Fatalf("dashboard header = %+v", d)
	}
	if d.Total != 8 || d.Active != 7 || d.DryRun != 1 || d.InFlight != 5 || d.Stalled != 1 ||
		d.Failed != 1 || d.Succeeded != 1 || d.PendingApproval != 1 {
		t.Fatalf("dashboard counts = %+v", d)
	}
	wantStates := map[string]int{"pending": 3, "locked": 0, "applying": 1, "validating": 1, "rolling_back": 0, "succeeded": 1, "failed": 1, "unspecified": 0}
	for k, want := range wantStates {
		if d.StateCounts[k] != want {
			t.Fatalf("state_counts[%s] = %d, want %d (%+v)", k, d.StateCounts[k], want, d.StateCounts)
		}
	}
	wantDelivery := map[string]int{"queued": 1, "pending_approval": 1, "delivering": 2, "delivered": 2, "rejected": 1, "other": 0}
	for k, want := range wantDelivery {
		if d.DeliveryCounts[k] != want {
			t.Fatalf("delivery_counts[%s] = %d, want %d (%+v)", k, d.DeliveryCounts[k], want, d.DeliveryCounts)
		}
	}
	wantApproval := map[string]int{"not_required": 5, "pending": 1, "approved": 0, "rejected": 1, "other": 0}
	for k, want := range wantApproval {
		if d.ApprovalCounts[k] != want {
			t.Fatalf("approval_counts[%s] = %d, want %d (%+v)", k, d.ApprovalCounts[k], want, d.ApprovalCounts)
		}
	}

	// In-flight rows: oldest updated_at first (applying stalled, then validating,
	// queued, approval, rejected); hostname joined from assets.
	if len(d.InFlightCommands) != 5 {
		t.Fatalf("in-flight rows = %+v", d.InFlightCommands)
	}
	wantInFlightOrder := []string{tenant + "-applying", tenant + "-validating", tenant + "-queued", tenant + "-approval", tenant + "-rejected"}
	for i, want := range wantInFlightOrder {
		if d.InFlightCommands[i].CommandID != want {
			t.Fatalf("in-flight[%d] = %s, want %s (%+v)", i, d.InFlightCommands[i].CommandID, want, d.InFlightCommands)
		}
	}
	first := d.InFlightCommands[0]
	if !first.Stalled || first.StateName != "applying" || first.DeliveryStatus != "delivering" ||
		first.Hostname != "dash-"+host || first.ChangeTicket != "CHG-A" || first.RequestedBy != "maker" ||
		first.AgeSeconds != 7200 || first.StateAgeSeconds != 1800 {
		t.Fatalf("first in-flight row = %+v", first)
	}
	if d.InFlightCommands[1].Stalled || d.InFlightCommands[1].StateName != "validating" ||
		!d.InFlightCommands[1].UpdatedAt.After(cutoff) {
		t.Fatalf("second in-flight row = %+v", d.InFlightCommands[1])
	}
	if d.InFlightCommands[3].ApprovalStatus != "pending" || d.InFlightCommands[3].DeliveryStatus != "pending_approval" {
		t.Fatalf("approval in-flight row = %+v", d.InFlightCommands[3])
	}

	// Recent failures include last_error and ticket; stalled is false.
	if len(d.RecentFailures) != 1 {
		t.Fatalf("recent failures = %+v", d.RecentFailures)
	}
	fail := d.RecentFailures[0]
	if fail.CommandID != tenant+"-failed" || fail.StateName != "failed" || fail.LastError != "reload failed" ||
		fail.ChangeTicket != "CHG-F" || fail.Stalled || fail.Hostname != "dash-"+host {
		t.Fatalf("failure row = %+v", fail)
	}

	// Cross-tenant isolation: the other tenant sees only its own command.
	od, err := pg.GetMigrationCommandDashboard(ctx, other, now)
	if err != nil {
		t.Fatalf("other dashboard: %v", err)
	}
	if od.Total != 1 || od.Active != 1 || od.InFlight != 1 || od.Failed != 0 || len(od.RecentFailures) != 0 ||
		len(od.InFlightCommands) != 1 || od.InFlightCommands[0].CommandID != other+"-cmd" ||
		od.InFlightCommands[0].HostUUID != otherHost {
		t.Fatalf("other dashboard = %+v", od)
	}
}
