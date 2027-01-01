package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for the tenant-scoped lifecycle event query used by
// remediation analytics (tenant isolation and time-window filtering).
func TestTenantLifecycleEventsLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "analytics-live-a-" + suffix
	tenantB := "analytics-live-b-" + suffix
	hostA := "analytics-host-a-" + suffix
	hostB := "analytics-host-b-" + suffix
	telA := "analytics-tel-a-" + suffix
	telB := "analytics-tel-b-" + suffix
	findingA := "analytics-finding-a-" + suffix
	findingB := "analytics-finding-b-" + suffix

	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid IN ($1,$2)`, hostA, hostB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM telemetry_payloads WHERE telemetry_id IN ($1,$2)`, telA, telB)
	})

	for _, host := range []struct{ uuid, tenant, tel, finding string }{
		{hostA, tenantA, telA, findingA},
		{hostB, tenantB, telB, findingB},
	} {
		if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
			HostUuid: host.uuid, Hostname: "analytics-" + suffix, OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
		}, "127.0.0.1", host.tenant); err != nil {
			t.Fatalf("upsert agent %s: %v", host.uuid, err)
		}
		if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
			TelemetryId:      host.tel,
			HostUuid:         host.uuid,
			ScanStartedUnix:  time.Now().Add(-2 * time.Minute).Unix(),
			ScanFinishedUnix: time.Now().Add(-time.Minute).Unix(),
			Findings: []*pb.CryptoFinding{{
				FindingId: host.finding, Severity: 4, Title: "Analytics finding " + suffix,
				Description: "test", AssetRef: "file:" + suffix + ".go", Algorithm: "RSA",
				PolicyRuleId: "JANUS-ANALYTICS-" + suffix, MigrationProfile: "hybrid",
			}},
		}); err != nil {
			t.Fatalf("insert telemetry %s: %v", host.uuid, err)
		}
	}

	now := time.Now().UTC()
	if err := pg.RecordLifecycleEvent(ctx, &FindingLifecycleEvent{
		EventID: "evt-recent-a-" + suffix, FindingID: findingA, HostUUID: hostA,
		EventType: "status_change", FromStatus: "open", ToStatus: "remediated", Actor: "alice",
	}); err != nil {
		t.Fatalf("record recent event A: %v", err)
	}
	if err := pg.RecordLifecycleEvent(ctx, &FindingLifecycleEvent{
		EventID: "evt-recent-b-" + suffix, FindingID: findingB, HostUUID: hostB,
		EventType: "status_change", FromStatus: "open", ToStatus: "accepted_risk", Actor: "bob",
	}); err != nil {
		t.Fatalf("record recent event B: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `
INSERT INTO finding_lifecycle_events (event_id, finding_id, host_uuid, event_type, from_status, to_status, actor, occurred_at)
VALUES ($1,$2,$3,'status_change','open','remediated','old', now() - interval '90 days')`,
		"evt-old-a-"+suffix, findingA, hostA); err != nil {
		t.Fatalf("insert old event A: %v", err)
	}

	eventsA, err := pg.TenantLifecycleEvents(ctx, tenantA, now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("tenant A events: %v", err)
	}
	if len(eventsA) != 1 || eventsA[0].EventID != "evt-recent-a-"+suffix || eventsA[0].ToStatus != "remediated" {
		t.Fatalf("tenant A events = %+v", eventsA)
	}
	eventsB, err := pg.TenantLifecycleEvents(ctx, tenantB, now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("tenant B events: %v", err)
	}
	if len(eventsB) != 1 || eventsB[0].EventID != "evt-recent-b-"+suffix || eventsB[0].ToStatus != "accepted_risk" {
		t.Fatalf("tenant B events = %+v", eventsB)
	}
	oldEvents, err := pg.TenantLifecycleEvents(ctx, tenantA, now.Add(-120*24*time.Hour))
	if err != nil {
		t.Fatalf("tenant A old events: %v", err)
	}
	if len(oldEvents) != 2 || oldEvents[0].EventID != "evt-old-a-"+suffix {
		t.Fatalf("tenant A wide-window events = %+v", oldEvents)
	}
}
