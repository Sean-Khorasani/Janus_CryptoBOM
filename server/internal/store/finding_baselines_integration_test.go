package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for schema 76 finding baselines: expiry/revocation audit,
// exclusion from findings + overview while active, DSAR export/purge.
func TestFindingBaselinesExpiryAuditAndSuppressionLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "fb-live-" + suffix
	host := "fb-host-" + suffix
	tel := "fb-tel-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM finding_baselines WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id=$1`, tenant)
	})
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: "Baseline Live"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
		HostUuid: host, Hostname: "fb-host", OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
	}, "127.0.0.1", tenant); err != nil {
		t.Fatalf("upsert agent: %v", err)
	}
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId: tel, HostUuid: host,
		ScanStartedUnix: time.Now().Add(-time.Minute).Unix(), ScanFinishedUnix: time.Now().Unix(),
		Findings: []*pb.CryptoFinding{
			{FindingId: "fb-f1-" + suffix, Severity: 4, Title: "A1", Description: "d", AssetRef: "src/app.go#L10", Algorithm: "RSA", PolicyRuleId: "R1", MigrationProfile: "m"},
			{FindingId: "fb-f2-" + suffix, Severity: 3, Title: "A2", Description: "d", AssetRef: "src/other.go#L5", Algorithm: "RSA", PolicyRuleId: "R2", MigrationProfile: "m"},
			{FindingId: "fb-f3-" + suffix, Severity: 2, Title: "A3", Description: "d", AssetRef: `C:\src\win.go#L7`, Algorithm: "AES", PolicyRuleId: "R3", MigrationProfile: "m"},
		},
	}); err != nil {
		t.Fatalf("insert telemetry: %v", err)
	}

	future := time.Now().UTC().Add(48 * time.Hour)
	expired := time.Now().UTC().Add(-time.Hour)
	b1, err := pg.UpsertFindingBaseline(ctx, &FindingBaseline{
		TenantID: tenant, Fingerprint: "fp-1", AssetRef: "src/app.go",
		PolicyRuleID: "R1", Algorithm: "RSA", Reason: "accepted legacy", ExpiresAt: &future,
	}, "op-live")
	if err != nil {
		t.Fatalf("create b1: %v", err)
	}
	b2, err := pg.UpsertFindingBaseline(ctx, &FindingBaseline{
		TenantID: tenant, Fingerprint: "fp-2", AssetRef: "C:/src/win.go",
		PolicyRuleID: "R3", Algorithm: "AES", Reason: "windows path", ExpiresAt: &future,
	}, "op-live")
	if err != nil {
		t.Fatalf("create b2: %v", err)
	}
	if b1.BaselineID == b2.BaselineID || b1.Status != "active" || b2.Status != "active" {
		t.Fatalf("created baselines = %+v / %+v", b1, b2)
	}
	list, err := pg.ListFindingBaselines(ctx, tenant)
	if err != nil || len(list) != 2 {
		t.Fatalf("list baselines = %+v err=%v", list, err)
	}
	for _, item := range list {
		if item.Status != "active" {
			t.Fatalf("expected active baseline: %+v", item)
		}
	}

	findings, total, err := pg.FindingsPaginated(ctx, QueryParams{Limit: 10, TenantID: tenant})
	if err != nil {
		t.Fatalf("findings default: %v", err)
	}
	if total != 1 || len(findings) != 1 || findings[0].PolicyRuleID != "R2" {
		t.Fatalf("active baselines should hide matching findings: total=%d rows=%+v", total, findings)
	}
	findings, total, err = pg.FindingsPaginated(ctx, QueryParams{Limit: 10, TenantID: tenant, IncludeBaselined: true})
	if err != nil || total != 3 || len(findings) != 3 {
		t.Fatalf("include baselined: total=%d rows=%d err=%v", total, len(findings), err)
	}
	ov, err := pg.Overview(ctx, tenant)
	if err != nil || ov.Findings != 1 {
		t.Fatalf("overview with active baselines = %+v err=%v", ov, err)
	}

	// Expire b1 and revoke b2; expired/revoked baselines stop suppressing and report status.
	b1, err = pg.UpsertFindingBaseline(ctx, &FindingBaseline{
		TenantID: tenant, Fingerprint: "fp-1", AssetRef: "src/app.go",
		PolicyRuleID: "R1", Algorithm: "RSA", Reason: "expired", ExpiresAt: &expired,
	}, "op-live")
	if err != nil || b1.Status != "expired" {
		t.Fatalf("expire b1 = %+v err=%v", b1, err)
	}
	b2, err = pg.RevokeFindingBaseline(ctx, tenant, b2.BaselineID, "admin-live")
	if err != nil || b2.Status != "revoked" || b2.RevokedBy != "admin-live" {
		t.Fatalf("revoke b2 = %+v err=%v", b2, err)
	}
	findings, total, err = pg.FindingsPaginated(ctx, QueryParams{Limit: 10, TenantID: tenant})
	if err != nil || total != 3 || len(findings) != 3 {
		t.Fatalf("expired/revoked baselines should not suppress: total=%d rows=%d err=%v", total, len(findings), err)
	}
	ov, err = pg.Overview(ctx, tenant)
	if err != nil || ov.Findings != 3 {
		t.Fatalf("overview after expiry/revoke = %+v err=%v", ov, err)
	}

	// DSAR export includes baseline records; purge removes them.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.FindingBaselines, &rows); err != nil {
		t.Fatalf("decode exported baselines: %v (%s)", err, string(exp.FindingBaselines))
	}
	if len(rows) != 2 {
		t.Fatalf("exported baselines = %+v", rows)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if counts["finding_baselines"] != 2 {
		t.Fatalf("purge finding_baselines = %d, want 2", counts["finding_baselines"])
	}
}
