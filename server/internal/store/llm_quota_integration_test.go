package store

import (
	"context"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for LLMTokenUsageSince quota aggregation (schema 69) across
// tenant/user scopes and the since cutoff. Skips unless
// JANUS_TEST_DATABASE_URL is set.
func TestLLMTokenUsageSinceLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := "llmquota-live"
	other := "llmquota-live-other"
	host := "llmquota-live-host"
	finding := "llmquota-live-finding"
	jobs := []string{"llmquota-job-alice", "llmquota-job-bob", "llmquota-job-old"}
	cleanup := func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM llm_analysis_jobs WHERE job_id = ANY($1)`, jobs)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM llm_analysis_jobs WHERE finding_id=$1`, finding)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM telemetry_payloads WHERE host_uuid=$1`, host)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid=$1`, host)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	}
	cleanup()
	t.Cleanup(cleanup)
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: "Quota Live"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: other, Name: "Quota Other"}); err != nil {
		t.Fatalf("create other tenant: %v", err)
	}
	if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
		HostUuid: host, Hostname: "quota-live", OsName: "linux", OsVersion: "6", Arch: "x86_64", AgentVersion: "test",
	}, "127.0.0.1", tenant); err != nil {
		t.Fatalf("upsert agent: %v", err)
	}
	now := time.Now()
	if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
		TelemetryId:      "llmquota-live-tel",
		HostUuid:         host,
		ScanStartedUnix:  now.Add(-2 * time.Minute).Unix(),
		ScanFinishedUnix: now.Add(-time.Minute).Unix(),
		Findings: []*pb.CryptoFinding{{
			FindingId: finding, Severity: int32(pb.RiskSeverityHigh), Title: "Quota finding",
			Description: "quota test", AssetRef: "file:quota.go", Algorithm: "RSA-2048",
			PolicyRuleId: "JANUS-QUOTA", MigrationProfile: "pqc-hybrid",
		}},
	}); err != nil {
		t.Fatalf("insert telemetry: %v", err)
	}
	for _, j := range []struct{ id, user string }{
		{jobs[0], "alice"}, {jobs[1], "bob"}, {jobs[2], "alice"},
	} {
		if err := pg.CreateAnalysisJob(ctx, &LLMAnalysisJob{
			JobID: j.id, FindingID: finding, JobType: "false_positive_triage", Status: "queued", CreatedBy: j.user,
		}); err != nil {
			t.Fatalf("create job %s: %v", j.id, err)
		}
	}
	prov := []struct {
		id, job string
		in, out int
	}{
		{"llmquota-prov-alice", jobs[0], 100, 50},
		{"llmquota-prov-bob", jobs[1], 20, 10},
		{"llmquota-prov-old", jobs[2], 400, 100},
	}
	for _, p := range prov {
		if err := pg.RecordProvenance(ctx, &LLMProvenance{
			ProvenanceID: p.id, JobID: p.job, FindingID: finding, Provider: "mock", Model: "m",
			PromptName: VerdictPromptNameForTest, PromptVersion: "1", InputHash: "h", OutputHash: "o",
			TokensIn: p.in, TokensOut: p.out, LatencyMS: 1,
		}); err != nil {
			t.Fatalf("record provenance %s: %v", p.id, err)
		}
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE llm_provenance SET created_at = now() - interval '2 days' WHERE provenance_id='llmquota-prov-old'`); err != nil {
		t.Fatalf("backdate old provenance: %v", err)
	}
	cleanupProv := func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM llm_provenance WHERE provenance_id LIKE 'llmquota-prov-%'`)
	}
	t.Cleanup(cleanupProv)
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM llm_analysis_jobs WHERE job_id = ANY($1)`, jobs)
	})

	since := time.Now().Add(-time.Hour)
	total, err := pg.LLMTokenUsageSince(ctx, tenant, "", since)
	if err != nil || total != 180 {
		t.Fatalf("tenant usage = %d err=%v, want 180", total, err)
	}
	alice, err := pg.LLMTokenUsageSince(ctx, tenant, "alice", since)
	if err != nil || alice != 150 {
		t.Fatalf("alice usage = %d err=%v, want 150", alice, err)
	}
	bob, err := pg.LLMTokenUsageSince(ctx, tenant, "bob", since)
	if err != nil || bob != 30 {
		t.Fatalf("bob usage = %d err=%v, want 30", bob, err)
	}
	// All-time window includes the backdated 500-token row.
	all, err := pg.LLMTokenUsageSince(ctx, tenant, "alice", time.Now().Add(-72*time.Hour))
	if err != nil || all != 650 {
		t.Fatalf("alice all-time usage = %d err=%v, want 650", all, err)
	}
	otherTotal, err := pg.LLMTokenUsageSince(ctx, other, "", since)
	if err != nil || otherTotal != 0 {
		t.Fatalf("other tenant usage = %d err=%v, want 0", otherTotal, err)
	}
	splitTenant, err := pg.LLMTokenUsageSplitSince(ctx, tenant, "", since)
	if err != nil || splitTenant.Input != 120 || splitTenant.Output != 60 {
		t.Fatalf("tenant split usage = %+v err=%v, want 120/60", splitTenant, err)
	}
	splitAlice, err := pg.LLMTokenUsageSplitSince(ctx, tenant, "alice", since)
	if err != nil || splitAlice.Input != 100 || splitAlice.Output != 50 {
		t.Fatalf("alice split usage = %+v err=%v, want 100/50", splitAlice, err)
	}
}

const VerdictPromptNameForTest = "finding-verdict"
