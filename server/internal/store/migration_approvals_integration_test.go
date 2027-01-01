package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for schema 114 m-of-n migration approvals: policy CRUD,
// pending commands held from agent drain, distinct-admin votes, release on
// threshold, rejection permanently non-deliverable, tenant isolation, DSAR.
func TestMigrationApprovalsAndDrainIsolationLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("migapp-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("migapp-other-%d", time.Now().UnixNano())
	host := tenant + "-host"
	otherHost := other + "-host"
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM migration_approval_policies WHERE tenant_id IN ($1,$2)`, tenant, other)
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
			HostUuid: item.host, Hostname: item.host, OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
		}, "127.0.0.1", item.tenantID); err != nil {
			t.Fatalf("upsert agent %s: %v", item.host, err)
		}
	}

	// Default no policy.
	if _, err := pg.GetMigrationApprovalPolicy(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing policy err = %v, want ErrNoRows", err)
	}
	p, err := pg.UpsertMigrationApprovalPolicy(ctx, &MigrationApprovalPolicy{TenantID: tenant, RequiredApprovals: 2, UpdatedBy: "root"})
	if err != nil || p.RequiredApprovals != 2 || p.UpdatedBy != "root" || p.UpdatedAt == nil {
		t.Fatalf("upsert policy = %+v err=%v", p, err)
	}
	if otherP, err := pg.GetMigrationApprovalPolicy(ctx, other); !errors.Is(err, pgx.ErrNoRows) || otherP != nil {
		t.Fatalf("cross-tenant policy err = %v", err)
	}

	mkCmd := func(id, targetHost string, dry bool) *pb.MigrationCommand {
		return &pb.MigrationCommand{
			CommandId: id, HostUuid: targetHost, TargetService: "nginx", MigrationProfile: "pqc",
			TargetKem: "ML-KEM-768", TargetSignature: "ML-DSA-65", ConfigPath: "/etc/nginx/nginx.conf",
			DryRun: dry, IssuedAtUnix: time.Now().Unix(),
		}
	}

	// Ungated wrapper stays queued immediately.
	delivery, err := pg.InsertMigrationCommandWithApproval(ctx, mkCmd(tenant+"-ungated", host, false), tenant, 0, "maker", "")
	if err != nil || delivery != "queued" {
		t.Fatalf("ungated insert delivery = %q err=%v", delivery, err)
	}
	// Drain picks up ungated command (clears it so subsequent drain assertions are isolated).
	drained, err := pg.DrainMigrationCommands(ctx, host)
	if err != nil || len(drained) != 1 || drained[0].CommandId != tenant+"-ungated" {
		t.Fatalf("drain ungated = %+v err=%v", drained, err)
	}

	// 2-of-N policy command held out of drain until threshold.
	c1 := mkCmd(fmt.Sprintf("%s-c1", tenant), host, false)
	delivery, err = pg.InsertMigrationCommandWithApproval(ctx, c1, tenant, 2, "maker-admin", "CHG-1001")
	if err != nil || delivery != "pending_approval" {
		t.Fatalf("gated insert delivery = %q err=%v", delivery, err)
	}
	// Defense-in-depth: even if delivery_status were set to 'queued' manually, pending approval_status still blocks drain.
	if _, err := pg.pool.Exec(ctx, `UPDATE migration_transactions SET delivery_status='queued' WHERE command_id=$1`, c1.CommandId); err != nil {
		t.Fatalf("force queued probe: %v", err)
	}
	drained, err = pg.DrainMigrationCommands(ctx, host)
	if err != nil || len(drained) != 0 {
		t.Fatalf("pending approval command leaked to drain = %+v err=%v", drained, err)
	}
	// Restore delivery_status to pending_approval via admin vote flow (it should have stayed pending_approval anyway).
	view, err := pg.GetMigrationCommandApproval(ctx, tenant, c1.CommandId)
	if err != nil || view.ApprovalStatus != "pending" || view.ApprovalRequired != 2 || view.Requester != "maker-admin" || view.ChangeTicket != "CHG-1001" {
		t.Fatalf("gated view = %+v err=%v", view, err)
	}
	// Cross-tenant lookup returns ErrNoRows.
	if _, err := pg.GetMigrationCommandApproval(ctx, other, c1.CommandId); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err = %v, want ErrNoRows", err)
	}

	// Self-approval, duplicate vote and non-pending conflicts use sentinel errors.
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := pg.DecideMigrationCommandApproval(ctx, tenant, c1.CommandId, "approve", "maker-admin", "", now); !errors.Is(err, ErrMigrationCommandSelfApproval) {
		t.Fatalf("self approve err = %v, want ErrMigrationCommandSelfApproval", err)
	}
	v1, err := pg.DecideMigrationCommandApproval(ctx, tenant, c1.CommandId, "approve", "admin-1", "first", now)
	if err != nil || v1.ApprovalStatus != "pending" || v1.ApprovalCount != 1 || v1.ApprovalRequired != 2 || len(v1.Approvals) != 1 {
		t.Fatalf("after vote 1 view = %+v err=%v", v1, err)
	}
	if _, err := pg.DecideMigrationCommandApproval(ctx, tenant, c1.CommandId, "approve", "admin-1", "again", now); !errors.Is(err, ErrMigrationCommandAlreadyVoted) {
		t.Fatalf("duplicate vote err = %v, want ErrMigrationCommandAlreadyVoted", err)
	}
	// Not deliverable after only 1 of 2 approvals.
	drained, err = pg.DrainMigrationCommands(ctx, host)
	if err != nil || len(drained) != 0 {
		t.Fatalf("partial approval command leaked to drain = %+v err=%v", drained, err)
	}
	v2, err := pg.DecideMigrationCommandApproval(ctx, tenant, c1.CommandId, "approve", "admin-2", "second", now.Add(time.Second))
	if err != nil || v2.ApprovalStatus != "approved" || v2.DeliveryStatus != "queued" || v2.ApprovalCount != 2 {
		t.Fatalf("after vote 2 view = %+v err=%v", v2, err)
	}
	if _, err := pg.DecideMigrationCommandApproval(ctx, tenant, c1.CommandId, "approve", "admin-3", "late", now); !errors.Is(err, ErrMigrationApprovalNotPending) {
		t.Fatalf("vote after approved err = %v, want ErrMigrationApprovalNotPending", err)
	}
	// Now drain delivers it and marks delivering (not re-drainable).
	drained, err = pg.DrainMigrationCommands(ctx, host)
	if err != nil || len(drained) != 1 || drained[0].CommandId != c1.CommandId {
		t.Fatalf("approved command drain = %+v err=%v", drained, err)
	}
	drained, err = pg.DrainMigrationCommands(ctx, host)
	if err != nil || len(drained) != 0 {
		t.Fatalf("double drain after delivery = %+v err=%v", drained, err)
	}

	// Rejection is immediate and permanently non-deliverable.
	c2 := mkCmd(fmt.Sprintf("%s-c2", tenant), host, true)
	// Dry-run commands never enter m-of-n hold even when requiredApprovals > 0.
	delivery, err = pg.InsertMigrationCommandWithApproval(ctx, c2, tenant, 2, "maker-admin", "")
	if err != nil || delivery != "queued" {
		t.Fatalf("dry-run with approval policy delivery = %q err=%v", delivery, err)
	}
	_, _ = pg.DrainMigrationCommands(ctx, host)
	c3 := mkCmd(fmt.Sprintf("%s-c3", tenant), host, false)
	if _, err := pg.InsertMigrationCommandWithApproval(ctx, c3, tenant, 2, "maker-admin", "CHG-1003"); err != nil {
		t.Fatalf("insert c3: %v", err)
	}
	if _, err := pg.DecideMigrationCommandApproval(ctx, tenant, c3.CommandId, "approve", "admin-1", "", now); err != nil {
		t.Fatalf("approve c3 first vote: %v", err)
	}
	rView, err := pg.DecideMigrationCommandApproval(ctx, tenant, c3.CommandId, "reject", "admin-2", "reject after partial", now)
	if err != nil || rView.ApprovalStatus != "rejected" || rView.DeliveryStatus != "rejected" || rView.ApprovalCount != 2 {
		t.Fatalf("rejected view = %+v err=%v", rView, err)
	}
	drained, err = pg.DrainMigrationCommands(ctx, host)
	if err != nil || len(drained) != 0 {
		t.Fatalf("rejected command leaked to drain = %+v err=%v", drained, err)
	}

	// List filters by status and policy-required flag; cross-tenant isolation.
	pendingList, err := pg.ListMigrationCommandApprovals(ctx, tenant, "pending")
	if err != nil || len(pendingList) != 0 {
		t.Fatalf("pending list = %+v err=%v", pendingList, err)
	}
	approvedList, err := pg.ListMigrationCommandApprovals(ctx, tenant, "approved")
	if err != nil || len(approvedList) != 1 || approvedList[0].CommandID != c1.CommandId || approvedList[0].ChangeTicket != "CHG-1001" {
		t.Fatalf("approved list = %+v err=%v", approvedList, err)
	}
	rejectedList, err := pg.ListMigrationCommandApprovals(ctx, tenant, "rejected")
	if err != nil || len(rejectedList) != 1 || rejectedList[0].CommandID != c3.CommandId {
		t.Fatalf("rejected list = %+v err=%v", rejectedList, err)
	}
	allList, err := pg.ListMigrationCommandApprovals(ctx, tenant, "all")
	if err != nil || len(allList) != 2 {
		t.Fatalf("all list = %+v err=%v", allList, err)
	}
	otherList, err := pg.ListMigrationCommandApprovals(ctx, other, "all")
	if err != nil || len(otherList) != 0 {
		t.Fatalf("other tenant list = %+v err=%v", otherList, err)
	}
	if _, err := pg.ListMigrationCommandApprovals(ctx, tenant, "bogus"); err == nil {
		t.Fatal("invalid status filter must return error")
	}
	// Cross-tenant vote returns pgx.ErrNoRows.
	if _, err := pg.DecideMigrationCommandApproval(ctx, other, c3.CommandId, "approve", "other-admin", "", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant vote err = %v, want ErrNoRows", err)
	}

	// DSAR export includes policy and votes (c1: 2 + c3: 2 = 4 votes); purge deletes them and other tenant untouched.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exportedPolicies []map[string]any
	if err := json.Unmarshal(exp.MigrationApprovalPolicies, &exportedPolicies); err != nil || len(exportedPolicies) != 1 {
		t.Fatalf("exported policies = %s err=%v", string(exp.MigrationApprovalPolicies), err)
	}
	var exportedVotes []map[string]any
	if err := json.Unmarshal(exp.MigrationApprovals, &exportedVotes); err != nil || len(exportedVotes) != 4 {
		t.Fatalf("exported votes = %s err=%v", string(exp.MigrationApprovals), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["migration_approval_policies"] != 1 || counts["migration_approvals"] != 4 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetMigrationApprovalPolicy(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("policy after purge err = %v, want ErrNoRows", err)
	}
	if deleted, err := pg.DeleteMigrationApprovalPolicy(ctx, tenant); err != nil || deleted {
		t.Fatalf("delete missing policy after purge = %v err=%v", deleted, err)
	}
}
