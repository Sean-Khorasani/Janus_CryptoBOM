package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for pagination limit clamping, deterministic component sort
// and findings hostname sort added for JT-019/JT-020.
func TestPaginationLimitsAndComponentSortLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "pagination-live-" + suffix
	hostA := "pagination-host-a-" + suffix
	hostB := "pagination-host-b-" + suffix
	telA := "pagination-tel-a-" + suffix
	telB := "pagination-tel-b-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid IN ($1,$2)`, hostA, hostB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM telemetry_payloads WHERE telemetry_id IN ($1,$2)`, telA, telB)
	})

	for _, host := range []struct{ uuid, name string }{{hostA, "a-host"}, {hostB, "b-host"}} {
		if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
			HostUuid: host.uuid, Hostname: host.name, OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
		}, "127.0.0.1", tenant); err != nil {
			t.Fatalf("upsert agent %s: %v", host.uuid, err)
		}
	}

	components := make([]*pb.CbomComponent, 0, 501)
	for i := 0; i < 501; i++ {
		components = append(components, &pb.CbomComponent{
			BomRef: fmt.Sprintf("pkg:comp-%03d@1", i), Name: fmt.Sprintf("comp-%03d", i),
			Version: "1", ComponentType: "library",
		})
	}
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId: telA, HostUuid: hostA,
		ScanStartedUnix: time.Now().Add(-time.Minute).Unix(), ScanFinishedUnix: time.Now().Unix(),
		Components: components,
		Findings: []*pb.CryptoFinding{
			{FindingId: "pag-a1-" + suffix, Severity: 4, Title: "A1", Description: "d", AssetRef: "file:a1", Algorithm: "RSA", PolicyRuleId: "R1", MigrationProfile: "m"},
			{FindingId: "pag-a2-" + suffix, Severity: 5, Title: "A2", Description: "d", AssetRef: "file:a2", Algorithm: "SHA-1", PolicyRuleId: "R2", MigrationProfile: "m"},
		},
	}); err != nil {
		t.Fatalf("insert telemetry A: %v", err)
	}
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId: telB, HostUuid: hostB,
		ScanStartedUnix: time.Now().Add(-time.Minute).Unix(), ScanFinishedUnix: time.Now().Unix(),
		Findings: []*pb.CryptoFinding{
			{FindingId: "pag-b1-" + suffix, Severity: 4, Title: "B1", Description: "d", AssetRef: "file:b1", Algorithm: "RSA", PolicyRuleId: "R1", MigrationProfile: "m"},
			{FindingId: "pag-b2-" + suffix, Severity: 5, Title: "B2", Description: "d", AssetRef: "file:b2", Algorithm: "SHA-1", PolicyRuleId: "R2", MigrationProfile: "m"},
		},
	}); err != nil {
		t.Fatalf("insert telemetry B: %v", err)
	}

	comps, total, err := pg.ComponentsPaginated(ctx, QueryParams{Limit: 9999, TenantID: tenant})
	if err != nil {
		t.Fatalf("ComponentsPaginated big limit: %v", err)
	}
	if total != 501 || len(comps) != 500 {
		t.Fatalf("big limit: total=%d len=%d, want 501/500", total, len(comps))
	}
	comps, _, err = pg.ComponentsPaginated(ctx, QueryParams{Limit: 0, TenantID: tenant})
	if err != nil || len(comps) != 100 {
		t.Fatalf("default limit: len=%d err=%v, want 100", len(comps), err)
	}
	comps, total, err = pg.ComponentsPaginated(ctx, QueryParams{Limit: 3, Sort: "name", Order: "asc", TenantID: tenant})
	if err != nil {
		t.Fatalf("ComponentsPaginated sorted: %v", err)
	}
	if total != 501 || len(comps) != 3 || comps[0].Name != "comp-000" || comps[1].Name != "comp-001" || comps[2].Name != "comp-002" {
		t.Fatalf("sorted components = %+v total=%d", comps, total)
	}

	findings, total, err := pg.FindingsPaginated(ctx, QueryParams{Limit: 9999, Sort: "hostname", Order: "asc", TenantID: tenant})
	if err != nil {
		t.Fatalf("FindingsPaginated hostname sort: %v", err)
	}
	if total != 4 || len(findings) != 4 {
		t.Fatalf("findings big limit: total=%d len=%d, want 4/4", total, len(findings))
	}
	if findings[0].Hostname != "a-host" || findings[1].Hostname != "a-host" || findings[2].Hostname != "b-host" || findings[3].Hostname != "b-host" {
		t.Fatalf("hostname sort order: %q %q %q %q", findings[0].Hostname, findings[1].Hostname, findings[2].Hostname, findings[3].Hostname)
	}
}
