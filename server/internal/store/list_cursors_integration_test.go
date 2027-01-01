package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for finding/component keyset cursors, deterministic ties and
// stable traversal when a newer finding is inserted mid-walk.
func TestFindingsAndComponentsCursorPaginationLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "cursor-list-" + suffix
	hostA := "cursor-a-" + suffix
	hostB := "cursor-b-" + suffix
	hostC := "cursor-c-" + suffix
	telA := "cursor-tel-a-" + suffix
	telB := "cursor-tel-b-" + suffix
	telC := "cursor-tel-c-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM telemetry_payloads WHERE telemetry_id IN ($1,$2,$3)`, telA, telB, telC)
	})
	for _, host := range []string{hostA, hostB, hostC} {
		if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
			HostUuid: host, Hostname: host, OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
		}, "127.0.0.1", tenant); err != nil {
			t.Fatalf("upsert %s: %v", host, err)
		}
	}
	scanFinished := time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC).Unix()
	components := []*pb.CbomComponent{}
	for i := 0; i < 4; i++ {
		components = append(components, &pb.CbomComponent{BomRef: fmt.Sprintf("pkg:a-%d", i), Name: fmt.Sprintf("a-%d", i), Version: "1", ComponentType: "library"})
	}
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId: telA, HostUuid: hostA, ScanStartedUnix: scanFinished - 60, ScanFinishedUnix: scanFinished,
		Components: components,
		Findings: []*pb.CryptoFinding{
			{FindingId: "cursor-f-a1-" + suffix, Severity: 5, Title: "A1", Description: "d", AssetRef: "a1", Algorithm: "RSA", PolicyRuleId: "R1", MigrationProfile: "m"},
			{FindingId: "cursor-f-a2-" + suffix, Severity: 5, Title: "A2", Description: "d", AssetRef: "a2", Algorithm: "RSA", PolicyRuleId: "R2", MigrationProfile: "m"},
			{FindingId: "cursor-f-a3-" + suffix, Severity: 3, Title: "A3", Description: "d", AssetRef: "a3", Algorithm: "RSA", PolicyRuleId: "R3", MigrationProfile: "m"},
		},
	}); err != nil {
		t.Fatalf("insert A: %v", err)
	}
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId: telB, HostUuid: hostB, ScanStartedUnix: scanFinished - 60, ScanFinishedUnix: scanFinished,
		Components: []*pb.CbomComponent{
			{BomRef: "pkg:b-0", Name: "b-0", Version: "1", ComponentType: "library"},
			{BomRef: "pkg:b-1", Name: "b-1", Version: "1", ComponentType: "library"},
			{BomRef: "pkg:b-2", Name: "b-2", Version: "1", ComponentType: "library"},
		},
		Findings: []*pb.CryptoFinding{
			{FindingId: "cursor-f-b1-" + suffix, Severity: 4, Title: "B1", Description: "d", AssetRef: "b1", Algorithm: "RSA", PolicyRuleId: "R4", MigrationProfile: "m"},
			{FindingId: "cursor-f-b2-" + suffix, Severity: 4, Title: "B2", Description: "d", AssetRef: "b2", Algorithm: "RSA", PolicyRuleId: "R5", MigrationProfile: "m"},
		},
	}); err != nil {
		t.Fatalf("insert B: %v", err)
	}

	// Component cursor walk (7 total, page size 2, host_uuid/bom_ref tie-breaks).
	var compCursor *ComponentCursor
	seenComponents := map[string]bool{}
	pages := 0
	for {
		page, total, err := pg.ComponentsPaginated(ctx, QueryParams{Limit: 2, TenantID: tenant, CursorComponent: compCursor})
		if err != nil {
			t.Fatalf("component page %d: %v", pages, err)
		}
		if total != 7 {
			t.Fatalf("component total = %d, want 7", total)
		}
		if len(page) == 0 {
			break
		}
		pages++
		for _, comp := range page {
			key := comp.HostUUID + "/" + comp.BomRef
			if seenComponents[key] {
				t.Fatalf("duplicate component %s", key)
			}
			seenComponents[key] = true
		}
		last := page[len(page)-1]
		compCursor = &ComponentCursor{
			ScanFinished: last.ScanFinished, HostUUID: last.HostUUID,
			BomRef: last.BomRef, ScanID: last.TelemetryID,
		}
		if len(page) < 2 {
			break
		}
	}
	if pages != 4 || len(seenComponents) != 7 {
		t.Fatalf("component walk pages=%d seen=%d, want 4/7", pages, len(seenComponents))
	}

	// Finding cursor walk (5 total, page size 2, severity/finding_id ties).
	var findingCursor *FindingCursor
	seenFindings := map[string]bool{}
	pages = 0
	insertedMidWalk := false
	var initialTotal int64
	for {
		page, total, err := pg.FindingsPaginated(ctx, QueryParams{Limit: 2, TenantID: tenant, CursorFinding: findingCursor})
		if err != nil {
			t.Fatalf("finding page %d: %v", pages, err)
		}
		if pages == 0 {
			initialTotal = total
			if total != 5 {
				t.Fatalf("initial finding total = %d, want 5", total)
			}
			// Insert a new severity-5 finding that sorts before the cursor position;
			// keyset traversal must not revisit, shift or include it in later pages.
			if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
				TelemetryId: telC, HostUuid: hostC, ScanStartedUnix: scanFinished - 60, ScanFinishedUnix: scanFinished,
				Findings: []*pb.CryptoFinding{
					{FindingId: "cursor-f-000-" + suffix, Severity: 5, Title: "New", Description: "d", AssetRef: "c1", Algorithm: "RSA", PolicyRuleId: "R6", MigrationProfile: "m"},
				},
			}); err != nil {
				t.Fatalf("insert newer finding: %v", err)
			}
			insertedMidWalk = true
		}
		if len(page) == 0 {
			break
		}
		pages++
		for _, f := range page {
			if f.FindingID == "cursor-f-000-"+suffix {
				t.Fatalf("cursor walk included newer finding inserted before cursor: %s", f.FindingID)
			}
			if seenFindings[f.FindingID] {
				t.Fatalf("duplicate finding %s", f.FindingID)
			}
			seenFindings[f.FindingID] = true
		}
		last := page[len(page)-1]
		findingCursor = &FindingCursor{Severity: last.Severity, FindingID: last.FindingID}
		if len(page) < 2 {
			break
		}
	}
	if !insertedMidWalk || initialTotal != 5 || pages != 3 || len(seenFindings) != 5 {
		t.Fatalf("finding walk inserted=%v total=%d pages=%d seen=%d, want true/5/3/5",
			insertedMidWalk, initialTotal, pages, len(seenFindings))
	}
}
