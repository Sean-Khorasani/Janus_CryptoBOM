package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	pb "github.com/janus-cbom/janus/server/internal/pb"
)

func TestFleetHealthQuarantineAndCommandBlockingLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "fh-live-a-" + suffix
	tenantB := "fh-live-b-" + suffix
	host1 := "fh-h1-" + suffix
	host2 := "fh-h2-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agent_quarantines WHERE host_uuid IN ($1,$2)`, host1, host2)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agent_commands WHERE host_uuid IN ($1,$2)`, host1, host2)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM migration_transactions WHERE host_uuid IN ($1,$2)`, host1, host2)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid IN ($1,$2)`, host1, host2)
	})
	if _, err := pg.pool.Exec(ctx, `
INSERT INTO assets (host_uuid, hostname, os_name, os_version, arch, execution_mode, tenant_id, managed_agent, last_seen)
VALUES ($1,$1,'Linux','1','x86_64',2,$3,true, now() - interval '2 hours'),
       ($2,$2,'Linux','1','x86_64',2,$3,true, now())`, host1, host2, tenantA); err != nil {
		t.Fatalf("insert assets: %v", err)
	}

	// One failed command for host1 and one completed command for host2.
	failCmd := &pb.MigrationCommand{
		CommandId: "fh-cmd-fail-" + suffix, HostUuid: host1, TargetService: "janus-agent",
		MigrationProfile: "scan-now",
	}
	if err := pg.EnqueueAgentCommand(ctx, failCmd); err != nil {
		t.Fatalf("enqueue fail cmd: %v", err)
	}
	if err := pg.AckAgentCommand(ctx, host1, failCmd.CommandId, false, "scan failed"); err != nil {
		t.Fatalf("ack fail cmd: %v", err)
	}
	okCmd := &pb.MigrationCommand{
		CommandId: "fh-cmd-ok-" + suffix, HostUuid: host2, TargetService: "janus-agent",
		MigrationProfile: "scan-now",
	}
	if err := pg.EnqueueAgentCommand(ctx, okCmd); err != nil {
		t.Fatalf("enqueue ok cmd: %v", err)
	}
	if err := pg.AckAgentCommand(ctx, host2, okCmd.CommandId, true, "scan accepted"); err != nil {
		t.Fatalf("ack ok cmd: %v", err)
	}

	since := time.Now().UTC().Add(-24 * time.Hour)
	snaps, err := pg.ListAgentHealthForTenant(ctx, tenantA, since)
	if err != nil || len(snaps) != 2 {
		t.Fatalf("health snaps = %+v err=%v", snaps, err)
	}
	byHost := map[string]AgentHealthSnapshot{}
	for _, s := range snaps {
		byHost[s.HostUUID] = s
	}
	h1 := byHost[host1]
	if !h1.Stalled || h1.Quarantined || h1.LifecycleStatus != "active" ||
		h1.CommandTotal != 1 || h1.CommandFailed != 1 || h1.LastSeen.IsZero() {
		t.Fatalf("host1 health = %+v", h1)
	}
	h2 := byHost[host2]
	if h2.Stalled || h2.Quarantined || h2.CommandTotal != 1 || h2.CommandFailed != 0 {
		t.Fatalf("host2 health = %+v", h2)
	}

	// Quarantine host1; cross-tenant quarantine is rejected.
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := pg.QuarantineAgent(ctx, tenantB, host1, "hijack", "op-b", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant quarantine err = %v", err)
	}
	if err := pg.QuarantineAgent(ctx, tenantA, host1, "malware suspected", "op-a", now); err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	if active, reason, err := pg.ActiveAgentQuarantine(ctx, host1); err != nil || !active || reason != "malware suspected" {
		t.Fatalf("active quarantine = active:%v reason:%q err=%v", active, reason, err)
	}
	if active, reason, err := pg.ActiveAgentQuarantine(ctx, host2); err != nil || active || reason != "" {
		t.Fatalf("unquarantined host = active:%v reason:%q err=%v", active, reason, err)
	}
	snaps, _ = pg.ListAgentHealthForTenant(ctx, tenantA, since)
	for _, s := range snaps {
		if s.HostUUID == host1 {
			if !s.Quarantined || s.QuarantineReason != "malware suspected" || s.QuarantinedBy != "op-a" ||
				s.QuarantinedAt == nil || !s.QuarantinedAt.Equal(now) {
				t.Fatalf("quarantined health = %+v", s)
			}
		}
	}

	// Durable agent commands and signed migrations are not delivered while
	// quarantined; other agents keep receiving commands.
	blockedAgentCmd := &pb.MigrationCommand{
		CommandId: "fh-cmd-blocked-" + suffix, HostUuid: host1, TargetService: "janus-agent",
		MigrationProfile: "scan-now",
	}
	if err := pg.EnqueueAgentCommand(ctx, blockedAgentCmd); err != nil {
		t.Fatalf("enqueue blocked agent cmd: %v", err)
	}
	if drained, err := pg.DrainAgentCommands(ctx, host1); err != nil || len(drained) != 0 {
		t.Fatalf("drain quarantined agent commands = %+v err=%v", drained, err)
	}
	if claimed, err := pg.ClaimAgentCommands(ctx, host1); err != nil || len(claimed) != 0 {
		t.Fatalf("claim quarantined agent commands = %+v err=%v", claimed, err)
	}
	if cmd, err := pg.AgentCommand(ctx, host1, blockedAgentCmd.CommandId); err != nil || cmd.Status != "queued" {
		t.Fatalf("blocked command status = %+v err=%v", cmd, err)
	}
	blockedMigration := &pb.MigrationCommand{
		CommandId: "fh-mig-blocked-" + suffix, HostUuid: host1, TargetService: "nginx",
		MigrationProfile: "hybrid", TargetKem: "ML-KEM-768", TargetSignature: "ML-DSA-65",
		ConfigPath: "/etc/nginx/nginx.conf", DryRun: false, IssuedAtUnix: time.Now().Unix(),
	}
	if _, err := pg.InsertMigrationCommandWithApproval(ctx, blockedMigration, tenantA, 0, "maker", ""); err != nil {
		t.Fatalf("insert blocked migration: %v", err)
	}
	if drained, err := pg.DrainMigrationCommands(ctx, host1); err != nil || len(drained) != 0 {
		t.Fatalf("drain quarantined migrations = %+v err=%v", drained, err)
	}
	otherMigration := &pb.MigrationCommand{
		CommandId: "fh-mig-other-" + suffix, HostUuid: host2, TargetService: "nginx",
		MigrationProfile: "hybrid", TargetKem: "ML-KEM-768", TargetSignature: "ML-DSA-65",
		ConfigPath: "/etc/nginx/nginx.conf", DryRun: false, IssuedAtUnix: time.Now().Unix(),
	}
	if _, err := pg.InsertMigrationCommandWithApproval(ctx, otherMigration, tenantA, 0, "maker", ""); err != nil {
		t.Fatalf("insert other migration: %v", err)
	}
	if drained, err := pg.DrainMigrationCommands(ctx, host2); err != nil || len(drained) != 1 || drained[0].CommandId != otherMigration.CommandId {
		t.Fatalf("drain other host migrations = %+v err=%v", drained, err)
	}

	// Release restores delivery; second release and cross-tenant release fail.
	if released, err := pg.ReleaseAgentQuarantine(ctx, tenantB, host1, "op-b", now); err != nil || released {
		t.Fatalf("cross-tenant release = %v err=%v", released, err)
	}
	if released, err := pg.ReleaseAgentQuarantine(ctx, tenantA, host1, "op-b", now.Add(time.Minute)); err != nil || !released {
		t.Fatalf("release = %v err=%v", released, err)
	}
	if active, reason, err := pg.ActiveAgentQuarantine(ctx, host1); err != nil || active || reason != "" {
		t.Fatalf("released quarantine = active:%v reason:%q err=%v", active, reason, err)
	}
	if released, err := pg.ReleaseAgentQuarantine(ctx, tenantA, host1, "op-b", now.Add(2*time.Minute)); err != nil || released {
		t.Fatalf("second release = %v err=%v", released, err)
	}
	if claimed, err := pg.ClaimAgentCommands(ctx, host1); err != nil || len(claimed) != 1 || claimed[0].CommandId != blockedAgentCmd.CommandId {
		t.Fatalf("post-release claimed commands = %+v err=%v", claimed, err)
	}
	if drained, err := pg.DrainMigrationCommands(ctx, host1); err != nil || len(drained) != 1 || drained[0].CommandId != blockedMigration.CommandId {
		t.Fatalf("post-release drained migrations = %+v err=%v", drained, err)
	}
	snaps, _ = pg.ListAgentHealthForTenant(ctx, tenantA, since)
	for _, s := range snaps {
		if s.HostUUID == host1 && (s.Quarantined || s.QuarantineReason != "" || s.QuarantinedAt != nil) {
			t.Fatalf("released health = %+v", s)
		}
	}
	otherSnaps, err := pg.ListAgentHealthForTenant(ctx, tenantB, since)
	if err != nil || len(otherSnaps) != 0 {
		t.Fatalf("tenant B health = %+v err=%v", otherSnaps, err)
	}
}
