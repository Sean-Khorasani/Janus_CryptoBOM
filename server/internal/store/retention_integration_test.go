package store

import (
	"context"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for retention purge expansion (schema 70): expired telemetry,
// historical scan runs/components/occurrences and terminal LLM jobs are purged
// per tenant while recent data and audit logs remain. Skips unless
// JANUS_TEST_DATABASE_URL is set.
func TestRetentionPurgeExpandedLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := "retention-live-acme"
	other := "retention-live-beta"
	oldHost := "retention-live-old"
	newHost := "retention-live-new"
	oldFinding := "retention-live-old-finding"
	newFinding := "retention-live-new-finding"
	oldJob := "retention-live-old-job"
	newJob := "retention-live-new-job"
	auditID := "retention-live-audit"
	cleanup := func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM llm_analysis_jobs WHERE job_id IN ($1,$2)`, oldJob, newJob)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid IN ($1,$2)`, oldHost, newHost)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM audit_logs WHERE log_id=$1`, auditID)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_settings WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	}
	cleanup()
	t.Cleanup(cleanup)
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	for _, h := range []string{oldHost, newHost} {
		if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
			HostUuid: h, Hostname: h, OsName: "linux", OsVersion: "6", Arch: "x86_64", AgentVersion: "test",
		}, "127.0.0.1", tenant); err != nil {
			t.Fatalf("upsert agent %s: %v", h, err)
		}
	}
	now := time.Now()
	oldStart := now.AddDate(0, 0, -10)
	oldTelemetry := "retention-live-old-tel"
	newTelemetry := "retention-live-new-tel"
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId: oldTelemetry, HostUuid: oldHost,
		ScanStartedUnix: oldStart.Unix(), ScanFinishedUnix: oldStart.Add(time.Minute).Unix(),
		Components: []*pb.CbomComponent{{BomRef: "pkg:old@1", Name: "oldlib", Version: "1"}},
		Findings: []*pb.CryptoFinding{{
			FindingId: oldFinding, Severity: int32(pb.RiskSeverityHigh), Title: "Old finding",
			Description: "old", AssetRef: "old.go", Algorithm: "RSA-2048",
			PolicyRuleId: "JANUS-OLD", MigrationProfile: "pqc-hybrid",
		}},
	}); err != nil {
		t.Fatalf("insert old telemetry: %v", err)
	}
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId: newTelemetry, HostUuid: newHost,
		ScanStartedUnix: now.Add(-2 * time.Minute).Unix(), ScanFinishedUnix: now.Add(-time.Minute).Unix(),
		Findings: []*pb.CryptoFinding{{
			FindingId: newFinding, Severity: int32(pb.RiskSeverityHigh), Title: "New finding",
			Description: "new", AssetRef: "new.go", Algorithm: "RSA-2048",
			PolicyRuleId: "JANUS-NEW", MigrationProfile: "pqc-hybrid",
		}},
	}); err != nil {
		t.Fatalf("insert new telemetry: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE telemetry_payloads SET received_at = now() - interval '10 days' WHERE telemetry_id=$1`, oldTelemetry); err != nil {
		t.Fatalf("backdate old telemetry: %v", err)
	}
	for _, j := range []struct {
		id, finding, user string
		ageDays           int
	}{
		{oldJob, oldFinding, "alice", 10},
		{newJob, newFinding, "bob", 0},
	} {
		if err := pg.CreateAnalysisJob(ctx, &LLMAnalysisJob{
			JobID: j.id, FindingID: j.finding, JobType: "false_positive_triage", Status: "completed", CreatedBy: j.user,
		}); err != nil {
			t.Fatalf("create job %s: %v", j.id, err)
		}
		if j.ageDays > 0 {
			if _, err := pg.pool.Exec(ctx, `UPDATE llm_analysis_jobs SET created_at = now() - make_interval(days => $2) WHERE job_id=$1`, j.id, j.ageDays); err != nil {
				t.Fatalf("backdate job %s: %v", j.id, err)
			}
		}
	}
	if err := pg.RecordProvenance(ctx, &LLMProvenance{
		ProvenanceID: "retention-live-prov", JobID: oldJob, FindingID: oldFinding,
		Provider: "mock", Model: "m", PromptName: "finding-verdict", PromptVersion: "1",
		InputHash: "h", OutputHash: "o", TokensIn: 10, TokensOut: 5, LatencyMS: 1,
	}); err != nil {
		t.Fatalf("record provenance: %v", err)
	}
	if err := pg.InsertAuditLog(ctx, &AuditLog{
		LogID: auditID, Username: "tester", Action: "RETENTION_LIVE", Details: "keep",
	}); err != nil {
		t.Fatalf("insert audit log: %v", err)
	}

	deleted, err := pg.PurgeOldTelemetryForTenant(ctx, tenant, 5)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if deleted == 0 {
		t.Fatal("expected purge to delete expired rows")
	}
	countRows := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := pg.pool.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatalf("count query %q: %v", q, err)
		}
		return n
	}
	if n := countRows(`SELECT count(*) FROM telemetry_payloads WHERE host_uuid=$1`, oldHost); n != 0 {
		t.Fatalf("old telemetry rows = %d, want 0", n)
	}
	if n := countRows(`SELECT count(*) FROM crypto_findings WHERE host_uuid=$1`, oldHost); n != 0 {
		t.Fatalf("old findings = %d, want 0", n)
	}
	if n := countRows(`SELECT count(*) FROM scan_runs WHERE host_uuid=$1`, oldHost); n != 0 {
		t.Fatalf("old scan runs = %d, want 0", n)
	}
	if n := countRows(`SELECT count(*) FROM scan_components WHERE host_uuid=$1`, oldHost); n != 0 {
		t.Fatalf("old scan components = %d, want 0", n)
	}
	if n := countRows(`SELECT count(*) FROM finding_occurrences WHERE host_uuid=$1`, oldHost); n != 0 {
		t.Fatalf("old finding occurrences = %d, want 0", n)
	}
	if n := countRows(`SELECT count(*) FROM llm_analysis_jobs WHERE job_id=$1`, oldJob); n != 0 {
		t.Fatalf("old llm job rows = %d, want 0", n)
	}
	if n := countRows(`SELECT count(*) FROM llm_provenance WHERE provenance_id='retention-live-prov'`); n != 0 {
		t.Fatalf("old llm provenance rows = %d, want 0", n)
	}
	if n := countRows(`SELECT count(*) FROM telemetry_payloads WHERE telemetry_id=$1`, newTelemetry); n != 1 {
		t.Fatalf("recent telemetry rows = %d, want 1", n)
	}
	if n := countRows(`SELECT count(*) FROM llm_analysis_jobs WHERE job_id=$1`, newJob); n != 1 {
		t.Fatalf("recent llm job rows = %d, want 1", n)
	}
	if n := countRows(`SELECT count(*) FROM audit_logs WHERE log_id=$1`, auditID); n != 1 {
		t.Fatalf("audit log rows = %d, want 1 (audit logs must be retained)", n)
	}

	// Legal hold blocks the purge.
	if _, err := pg.pool.Exec(ctx, `INSERT INTO tenant_settings (tenant_id, legal_hold, legal_hold_reason)
VALUES ($1, true, 'hold') ON CONFLICT (tenant_id) DO UPDATE SET legal_hold=true, legal_hold_reason='hold'`, tenant); err != nil {
		t.Fatalf("set legal hold: %v", err)
	}
	if _, err := pg.PurgeOldTelemetryForTenant(ctx, tenant, 5); err != ErrTenantLegalHold {
		t.Fatalf("legal hold purge err = %v, want ErrTenantLegalHold", err)
	}
}
