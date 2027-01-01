package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	pb "github.com/janus-cbom/janus/server/internal/pb"
)

func liveTestPostgres(t *testing.T, ctx context.Context) *Postgres {
	t.Helper()
	url := os.Getenv("JANUS_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set JANUS_TEST_DATABASE_URL to run distributed live-DB tests")
	}
	pg, err := NewPostgres(ctx, PostgresConfig{
		DatabaseURL: url, MaxConns: 4, MinConns: 1,
		MaxConnLifetime: time.Minute, MaxConnIdleTime: time.Minute,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pg.Close)
	if err := pg.EnsureSchema(ctx); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}
	return pg
}

func TestMigrationCommandDrainAcrossReplicasLive(t *testing.T) {
	ctx := context.Background()
	pgA := liveTestPostgres(t, ctx)
	pgB := liveTestPostgres(t, ctx)
	host := "dist-mig-host"
	cleanup := func() {
		_, _ = pgA.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid=$1`, host)
	}
	cleanup()
	defer cleanup()
	if err := pgA.UpsertAgent(ctx, &pb.AgentRegistration{
		HostUuid: host, Hostname: "dist-mig", OsName: "linux", Arch: "x86_64", AgentVersion: "test",
	}, "127.0.0.1", "default"); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	cmd := &pb.MigrationCommand{
		CommandId: "dist-mig-cmd-1", HostUuid: host, TargetService: "nginx",
		MigrationProfile: "pqc-hybrid", TargetKem: "ML-KEM-768", TargetSignature: "ML-DSA-65",
		ConfigPath: "/etc/nginx/nginx.conf", DryRun: true, IssuedAtUnix: time.Now().Unix(),
	}
	if err := pgA.InsertMigrationCommand(ctx, cmd); err != nil {
		t.Fatalf("insert command on replica A: %v", err)
	}
	// Duplicate enqueue is idempotent/no-op.
	if err := pgA.InsertMigrationCommand(ctx, cmd); err != nil {
		t.Fatalf("duplicate insert: %v", err)
	}
	// Replica B claims the queued command; replica A no longer sees it.
	claimed, err := pgB.DrainMigrationCommands(ctx, host)
	if err != nil {
		t.Fatalf("drain on replica B: %v", err)
	}
	if len(claimed) != 1 || claimed[0].CommandId != cmd.CommandId || claimed[0].TargetKem != "ML-KEM-768" {
		t.Fatalf("replica B claimed = %+v", claimed)
	}
	again, err := pgA.DrainMigrationCommands(ctx, host)
	if err != nil || len(again) != 0 {
		t.Fatalf("replica A drained duplicate claim: %+v err=%v", again, err)
	}
	// A crashed/failed delivery can be requeued and claimed again.
	if err := pgA.RequeueMigrationCommands(ctx, host); err != nil {
		t.Fatalf("requeue: %v", err)
	}
	reclaimed, err := pgB.DrainMigrationCommands(ctx, host)
	if err != nil || len(reclaimed) != 1 || reclaimed[0].CommandId != cmd.CommandId {
		t.Fatalf("reclaimed after requeue = %+v err=%v", reclaimed, err)
	}
	if err := pgB.MarkMigrationCommandDelivered(ctx, cmd.CommandId); err != nil {
		t.Fatalf("mark delivered: %v", err)
	}
	// Another fresh pool (simulated restart) sees no queued command and the
	// transaction delivery state is consistent.
	pgC := liveTestPostgres(t, ctx)
	after, err := pgC.DrainMigrationCommands(ctx, host)
	if err != nil || len(after) != 0 {
		t.Fatalf("fresh replica drained delivered command: %+v err=%v", after, err)
	}
	var status string
	if err := pgA.pool.QueryRow(ctx, `SELECT delivery_status FROM migration_transactions WHERE command_id=$1`, cmd.CommandId).Scan(&status); err != nil {
		t.Fatalf("query delivery_status: %v", err)
	}
	if status != "delivered" {
		t.Fatalf("delivery_status = %q, want delivered", status)
	}
	var count int
	if err := pgA.pool.QueryRow(ctx, `SELECT count(*) FROM migration_transactions WHERE command_id=$1`, cmd.CommandId).Scan(&count); err != nil || count != 1 {
		t.Fatalf("command row count = %d err=%v, want 1", count, err)
	}
}

func TestEventBusNotifyListenAcrossReplicasLive(t *testing.T) {
	ctx := context.Background()
	pgA := liveTestPostgres(t, ctx)
	pgB := liveTestPostgres(t, ctx)
	listenCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	received := make(chan EventMessage, 4)
	listenErr := make(chan error, 1)
	go func() {
		listenErr <- pgB.ListenEvents(listenCtx, func(msg EventMessage) {
			received <- msg
		})
	}()
	// Publish repeatedly (within a short window) so the LISTEN subscription is
	// definitely active before we assert delivery.
	var msg EventMessage
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data := json.RawMessage(`{"host_uuid":"h1","findings":2}`)
		if err := pgA.NotifyEvent(ctx, "replica-a", "tenant-x", "telemetry_update", data); err != nil {
			t.Fatalf("notify: %v", err)
		}
		select {
		case msg = <-received:
		case <-time.After(100 * time.Millisecond):
			continue
		}
		break
	}
	if msg.Type != "telemetry_update" || msg.Origin != "replica-a" || msg.Tenant != "tenant-x" ||
		string(msg.Data) != `{"host_uuid":"h1","findings":2}` {
		t.Fatalf("received cross-replica event = %+v", msg)
	}
	// Oversized events are rejected so NOTIFY payload limits are never exceeded.
	big := make([]byte, 8000)
	for i := range big {
		big[i] = 'a'
	}
	if err := pgA.NotifyEvent(ctx, "replica-a", "tenant-x", "big", map[string]any{"blob": string(big)}); err == nil {
		t.Fatal("expected oversized NOTIFY payload to be rejected")
	}
	cancel()
	select {
	case <-listenErr:
	case <-time.After(2 * time.Second):
		t.Fatal("ListenEvents did not stop after context cancel")
	}
}
