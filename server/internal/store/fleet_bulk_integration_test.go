package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestFleetBulkOperationsProgressAndRollbackLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "fb-live-a-" + suffix
	tenantB := "fb-live-b-" + suffix
	host1 := "fb-h1-" + suffix
	host2 := "fb-h2-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agent_bulk_operations WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agent_profile_mappings WHERE host_uuid IN ($1,$2)`, host1, host2)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid IN ($1,$2)`, host1, host2)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM config_profiles WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
	})
	for _, host := range []string{host1, host2} {
		if _, err := pg.pool.Exec(ctx, `
INSERT INTO assets (host_uuid, hostname, os_name, os_version, arch, execution_mode, tenant_id)
VALUES ($1,$1,'Linux','1','x86_64',2,$2)`, host, tenantA); err != nil {
			t.Fatalf("insert asset %s: %v", host, err)
		}
	}
	p1 := ConfigProfile{TenantID: tenantA, Name: "p1", MinKeySize: 3072}
	if err := pg.CreateConfigProfileForTenant(ctx, tenantA, &p1); err != nil {
		t.Fatalf("profile p1: %v", err)
	}
	p2 := ConfigProfile{TenantID: tenantA, Name: "p2", MinKeySize: 4096}
	if err := pg.CreateConfigProfileForTenant(ctx, tenantA, &p2); err != nil {
		t.Fatalf("profile p2: %v", err)
	}
	if err := pg.MapAgentToProfileForTenant(ctx, tenantA, host1, p1.ProfileID); err != nil {
		t.Fatalf("initial map: %v", err)
	}

	// Bulk scan-control operation enqueues per-agent commands and derives
	// progress from command delivery/ack state.
	scanOp := &AgentBulkOperation{
		GroupID: "grp-live", GroupName: "Live Group", Action: "scan-now", Actor: "op-a",
		Items: []AgentBulkOperationItem{{HostUUID: host1, Hostname: host1}, {HostUUID: host2, Hostname: host2}},
	}
	if err := pg.CreateAgentBulkOperation(ctx, tenantA, scanOp); err != nil {
		t.Fatalf("create scan op: %v", err)
	}
	if scanOp.OperationID == "" {
		t.Fatal("scan op missing id")
	}
	got, err := pg.GetAgentBulkOperation(ctx, tenantA, scanOp.OperationID)
	if err != nil {
		t.Fatalf("get scan op: %v", err)
	}
	if got.Status != "queued" || got.TotalItems != 2 || got.PendingItems != 2 || len(got.Items) != 2 ||
		got.Items[0].CommandID == "" || got.Items[1].CommandID == "" || got.GroupName != "Live Group" {
		t.Fatalf("created scan op = %+v", got)
	}
	cmd1 := got.Items[0].CommandID
	cmd2 := got.Items[1].CommandID
	storedCmd, err := pg.AgentCommand(ctx, host1, cmd1)
	if err != nil || storedCmd.Command != "scan-now" || storedCmd.Status != "queued" {
		t.Fatalf("enqueued command = %+v err=%v", storedCmd, err)
	}
	claimed, err := pg.ClaimAgentCommands(ctx, host1)
	if err != nil || len(claimed) == 0 || claimed[0].CommandId != cmd1 {
		t.Fatalf("claimed commands = %+v err=%v", claimed, err)
	}
	got, _ = pg.GetAgentBulkOperation(ctx, tenantA, scanOp.OperationID)
	if got.Status != "in_progress" || got.Items[0].Status != "delivered" || got.PendingItems != 2 {
		t.Fatalf("after delivery = %+v", got)
	}
	if err := pg.AckAgentCommand(ctx, host1, cmd1, true, "Scan accepted"); err != nil {
		t.Fatalf("ack cmd1: %v", err)
	}
	got, _ = pg.GetAgentBulkOperation(ctx, tenantA, scanOp.OperationID)
	if got.Status != "in_progress" || got.CompletedItems != 1 || got.PendingItems != 1 || got.Items[0].Status != "completed" {
		t.Fatalf("after success ack = %+v", got)
	}
	if err := pg.AckAgentCommand(ctx, host2, cmd2, false, "agent busy"); err != nil {
		t.Fatalf("ack cmd2: %v", err)
	}
	got, _ = pg.GetAgentBulkOperation(ctx, tenantA, scanOp.OperationID)
	if got.Status != "partially_completed" || got.CompletedItems != 1 || got.FailedItems != 1 || got.PendingItems != 0 ||
		got.Items[1].Status != "failed" || got.Items[1].Error != "agent busy" {
		t.Fatalf("after mixed acks = %+v", got)
	}
	if _, err := pg.RollbackAgentBulkOperation(ctx, tenantA, scanOp.OperationID, "op-a", time.Now().UTC()); !errors.Is(err, ErrBulkOperationNotRollbackable) {
		t.Fatalf("scan rollback err = %v, want ErrNotRollbackable", err)
	}

	// Bulk profile assignment records prior mappings and can be rolled back.
	assignOp := &AgentBulkOperation{
		GroupID: "grp-live", GroupName: "Live Group", Action: "assign-profile", ProfileID: p2.ProfileID, Actor: "op-a",
		Items: []AgentBulkOperationItem{{HostUUID: host1, Hostname: host1}, {HostUUID: host2, Hostname: host2}},
	}
	if err := pg.CreateAgentBulkOperation(ctx, tenantA, assignOp); err != nil {
		t.Fatalf("create assign op: %v", err)
	}
	got, err = pg.GetAgentBulkOperation(ctx, tenantA, assignOp.OperationID)
	if err != nil {
		t.Fatalf("get assign op: %v", err)
	}
	if got.Status != "completed" || got.CompletedItems != 2 || got.TotalItems != 2 ||
		!got.Items[0].PreviousProfileSet || got.Items[0].PreviousProfileID != p1.ProfileID ||
		got.Items[0].ResultProfileID != p2.ProfileID || got.Items[0].CommandID != "" ||
		got.Items[1].PreviousProfileSet || got.Items[1].ResultProfileID != p2.ProfileID {
		t.Fatalf("assign op = %+v", got)
	}
	var mapped string
	if err := pg.pool.QueryRow(ctx, `SELECT profile_id FROM agent_profile_mappings WHERE host_uuid=$1`, host2).Scan(&mapped); err != nil || mapped != p2.ProfileID {
		t.Fatalf("host2 mapping = %q err=%v", mapped, err)
	}
	rolled, err := pg.RollbackAgentBulkOperation(ctx, tenantA, assignOp.OperationID, "op-b", time.Now().UTC())
	if err != nil {
		t.Fatalf("rollback assign op: %v", err)
	}
	if rolled.Status != "rolled_back" || rolled.RolledBackItems != 2 || rolled.FailedItems != 0 || rolled.RollbackBy != "op-b" || rolled.RolledBackAt == nil {
		t.Fatalf("rolled op = %+v", rolled)
	}
	if err := pg.pool.QueryRow(ctx, `SELECT profile_id FROM agent_profile_mappings WHERE host_uuid=$1`, host1).Scan(&mapped); err != nil || mapped != p1.ProfileID {
		t.Fatalf("host1 restored mapping = %q err=%v", mapped, err)
	}
	var host2Mappings int
	if err := pg.pool.QueryRow(ctx, `SELECT COUNT(*) FROM agent_profile_mappings WHERE host_uuid=$1`, host2).Scan(&host2Mappings); err != nil || host2Mappings != 0 {
		t.Fatalf("host2 mapping not cleared: count=%d err=%v", host2Mappings, err)
	}
	if _, err := pg.RollbackAgentBulkOperation(ctx, tenantA, assignOp.OperationID, "op-b", time.Now().UTC()); !errors.Is(err, ErrBulkOperationAlreadyRolledBack) {
		t.Fatalf("second rollback err = %v, want ErrAlreadyRolledBack", err)
	}

	// Partial rollback when a mapping was externally changed after the op.
	assign2 := &AgentBulkOperation{
		GroupID: "grp-live", GroupName: "Live Group", Action: "assign-profile", ProfileID: p2.ProfileID, Actor: "op-a",
		Items: []AgentBulkOperationItem{{HostUUID: host1, Hostname: host1}, {HostUUID: host2, Hostname: host2}},
	}
	if err := pg.CreateAgentBulkOperation(ctx, tenantA, assign2); err != nil {
		t.Fatalf("create assign2: %v", err)
	}
	if err := pg.MapAgentToProfileForTenant(ctx, tenantA, host2, p1.ProfileID); err != nil {
		t.Fatalf("external remap host2: %v", err)
	}
	rolled2, err := pg.RollbackAgentBulkOperation(ctx, tenantA, assign2.OperationID, "op-b", time.Now().UTC())
	if err != nil {
		t.Fatalf("partial rollback: %v", err)
	}
	if rolled2.Status != "rollback_partial" || rolled2.RolledBackItems != 1 || rolled2.FailedItems != 1 ||
		rolled2.Items[1].Status != "rollback_failed" ||
		rolled2.Items[1].Error != "profile mapping changed since operation" {
		t.Fatalf("partial rollback op = %+v", rolled2)
	}

	// Listing is tenant-scoped and newest first; other tenants cannot read or
	// roll back operations.
	listA, err := pg.ListAgentBulkOperations(ctx, tenantA, 10)
	if err != nil || len(listA) != 3 || listA[0].OperationID != assign2.OperationID || listA[0].Items != nil {
		t.Fatalf("tenant A list = %+v err=%v", listA, err)
	}
	listB, err := pg.ListAgentBulkOperations(ctx, tenantB, 10)
	if err != nil || len(listB) != 0 {
		t.Fatalf("tenant B list = %+v err=%v", listB, err)
	}
	if _, err := pg.GetAgentBulkOperation(ctx, tenantB, assign2.OperationID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err = %v", err)
	}
}
