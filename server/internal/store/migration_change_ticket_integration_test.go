package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for schema 118 ITSM change ticket linkage: tenant
// require_change_ticket setting round-trip, migration_transactions
// change_ticket persistence through insert, approval view and Migrations list.
func TestMigrationChangeTicketStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("migchg-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("migchg-other-%d", time.Now().UnixNano())
	host := tenant + "-host"
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM migration_transactions WHERE host_uuid=$1`, host)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_settings WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
		HostUuid: host, Hostname: host, OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
	}, "127.0.0.1", tenant); err != nil {
		t.Fatalf("upsert agent: %v", err)
	}

	// Default require_change_ticket=false; upsert true persists; other tenant stays false.
	s, err := pg.GetTenantSettings(ctx, tenant)
	if err != nil || s.RequireChangeTicket {
		t.Fatalf("default require_change_ticket = %+v err=%v", s, err)
	}
	s.RequireChangeTicket = true
	if err := pg.UpsertTenantSettings(ctx, tenant, s, "admin"); err != nil {
		t.Fatalf("upsert require_change_ticket: %v", err)
	}
	loaded, err := pg.GetTenantSettings(ctx, tenant)
	if err != nil || !loaded.RequireChangeTicket || loaded.UpdatedBy != "admin" {
		t.Fatalf("loaded require_change_ticket = %+v err=%v", loaded, err)
	}
	otherSettings, err := pg.GetTenantSettings(ctx, other)
	if err != nil || otherSettings.RequireChangeTicket {
		t.Fatalf("other tenant require_change_ticket = %+v err=%v", otherSettings, err)
	}

	// Ticket persists through the approval insert path and is visible to
	// approvers and in the tenant-scoped migration history.
	cmd := &pb.MigrationCommand{
		CommandId: tenant + "-cmd", HostUuid: host, TargetService: "nginx", MigrationProfile: "pqc",
		TargetKem: "ML-KEM-768", TargetSignature: "ML-DSA-65", ConfigPath: "/etc/nginx/nginx.conf",
		DryRun: false, IssuedAtUnix: time.Now().Unix(),
	}
	delivery, err := pg.InsertMigrationCommandWithApproval(ctx, cmd, tenant, 1, "maker", "CHG-LIVE-1")
	if err != nil || delivery != "pending_approval" {
		t.Fatalf("insert with ticket = %q err=%v", delivery, err)
	}
	view, err := pg.GetMigrationCommandApproval(ctx, tenant, cmd.CommandId)
	if err != nil || view.ChangeTicket != "CHG-LIVE-1" {
		t.Fatalf("approval view change ticket = %+v err=%v", view, err)
	}
	migs, err := pg.Migrations(ctx, tenant)
	if err != nil {
		t.Fatalf("migrations: %v", err)
	}
	found := false
	for _, m := range migs {
		if m.CommandID == cmd.CommandId {
			found = true
			if m.ChangeTicket != "CHG-LIVE-1" || m.DryRun {
				t.Fatalf("migration row change ticket = %+v", m)
			}
		}
	}
	if !found {
		t.Fatalf("inserted command not in tenant migrations: %+v", migs)
	}
	otherMigs, err := pg.Migrations(ctx, other)
	if err != nil || len(otherMigs) != 0 {
		t.Fatalf("cross-tenant migrations leaked = %+v err=%v", otherMigs, err)
	}

	// Commands without a ticket still store the empty default.
	unticketed := &pb.MigrationCommand{
		CommandId: tenant + "-cmd-2", HostUuid: host, TargetService: "nginx", MigrationProfile: "pqc",
		TargetKem: "ML-KEM-768", TargetSignature: "ML-DSA-65", ConfigPath: "/etc/nginx/nginx.conf",
		DryRun: true, IssuedAtUnix: time.Now().Unix(),
	}
	if delivery, err := pg.InsertMigrationCommandWithApproval(ctx, unticketed, tenant, 0, "maker", ""); err != nil || delivery != "queued" {
		t.Fatalf("insert without ticket = %q err=%v", delivery, err)
	}
	view2, err := pg.GetMigrationCommandApproval(ctx, tenant, unticketed.CommandId)
	if err != nil || view2.ChangeTicket != "" {
		t.Fatalf("unticketed view = %+v err=%v", view2, err)
	}
}
