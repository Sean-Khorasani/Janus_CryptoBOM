package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB smoke for tenant policy revision history and latest-telemetry lookup
// (JT-046). Skips unless JANUS_TEST_DATABASE_URL is set.
func TestTenantPolicyRevisionsAndLatestTelemetryLive(t *testing.T) {
	url := os.Getenv("JANUS_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set JANUS_TEST_DATABASE_URL to run the live-DB smoke test")
	}
	ctx := context.Background()
	pg, err := NewPostgres(ctx, PostgresConfig{DatabaseURL: url, MaxConns: 4, MinConns: 1,
		MaxConnLifetime: time.Minute, MaxConnIdleTime: time.Minute})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer pg.Close()
	if err := pg.EnsureSchema(ctx); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}

	const tenant = "policytest"
	const otherTenant = "policytest-other"
	const host = "policytest-host-1"
	cleanup := func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_policy_revisions WHERE tenant_id IN ($1,$2)`, tenant, otherTenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_policy_profiles WHERE tenant_id IN ($1,$2)`, tenant, otherTenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_policy_state WHERE tenant_id IN ($1,$2)`, tenant, otherTenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid=$1`, host)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, otherTenant)
	}
	// Make the test repeatable against a shared development database too.
	cleanup()
	t.Cleanup(cleanup)
	_ = pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: "Policy Revision Test"})
	_ = pg.CreateTenant(ctx, &Tenant{TenantID: otherTenant, Name: "Policy Revision Other"})
	if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
		HostUuid: host, Hostname: "policy-host", OsName: "linux", Arch: "x86_64", AgentVersion: "test",
	}, "127.0.0.1", tenant); err != nil {
		t.Fatalf("upsert agent: %v", err)
	}

	p1 := `{"version":"live-policy","minimum_rsa_key_bits":2048,"require_tls_13":false,"preferred_kem":"X25519MLKEM768","preferred_signature":"ML-DSA-65"}`
	p2 := `{"version":"live-policy","minimum_rsa_key_bits":4096,"require_tls_13":true,"preferred_kem":"X25519MLKEM768","preferred_signature":"ML-DSA-87"}`
	if err := pg.SaveTenantPolicyProfileRevision(ctx, tenant, "live-policy", p1, "alice", "import"); err != nil {
		t.Fatalf("save revision 1: %v", err)
	}
	if err := pg.SaveTenantPolicyProfileRevision(ctx, tenant, "live-policy", p2, "alice", "update"); err != nil {
		t.Fatalf("save revision 2: %v", err)
	}
	revs, err := pg.ListTenantPolicyRevisions(ctx, tenant, "live-policy")
	if err != nil {
		t.Fatalf("list revisions: %v", err)
	}
	if len(revs) != 2 || revs[0].Action != "update" || revs[1].Action != "import" || revs[0].ProfileJSON != p2 || revs[1].ProfileJSON != p1 {
		t.Fatalf("revisions = %+v", revs)
	}
	if other, err := pg.ListTenantPolicyRevisions(ctx, otherTenant, "live-policy"); err != nil || len(other) != 0 {
		t.Fatalf("other tenant revisions = %+v err=%v", other, err)
	}
	if _, err := pg.GetTenantPolicyRevision(ctx, otherTenant, "live-policy", revs[0].RevisionID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant revision lookup err = %v, want ErrNoRows", err)
	}
	got, err := pg.GetTenantPolicyRevision(ctx, tenant, "live-policy", revs[1].RevisionID)
	if err != nil || got.ProfileJSON != p1 {
		t.Fatalf("get revision 1 = %+v err=%v", got, err)
	}
	// Current profile row reflects the latest write.
	cur, err := pg.GetTenantPolicyProfile(ctx, tenant, "live-policy")
	if err != nil || cur.ProfileJSON != p2 {
		t.Fatalf("current profile = %+v err=%v", cur, err)
	}

	// LatestTelemetryForTenant returns only each host's newest payload.
	older := &pb.CbomTelemetryPayload{TelemetryId: "policy-live-old", HostUuid: host, ScanStartedUnix: 100, ScanFinishedUnix: 110,
		Components: []*pb.CbomComponent{{BomRef: "old"}}}
	newer := &pb.CbomTelemetryPayload{TelemetryId: "policy-live-new", HostUuid: host, ScanStartedUnix: 200, ScanFinishedUnix: 210,
		Components: []*pb.CbomComponent{{BomRef: "new"}}}
	if err := pg.InsertTelemetry(ctx, older); err != nil {
		t.Fatalf("insert older telemetry: %v", err)
	}
	if err := pg.InsertTelemetry(ctx, newer); err != nil {
		t.Fatalf("insert newer telemetry: %v", err)
	}
	latest, err := pg.LatestTelemetryForTenant(ctx, tenant, 10)
	if err != nil {
		t.Fatalf("latest telemetry: %v", err)
	}
	if len(latest) != 1 || latest[0].TelemetryId != "policy-live-new" || len(latest[0].Components) != 1 || latest[0].Components[0].BomRef != "new" {
		t.Fatalf("latest telemetry = %+v", latest)
	}
	if otherLatest, err := pg.LatestTelemetryForTenant(ctx, otherTenant, 10); err != nil || len(otherLatest) != 0 {
		t.Fatalf("other tenant latest = %+v err=%v", otherLatest, err)
	}
	// limit+1 style query supports truncation detection.
	if capped, err := pg.LatestTelemetryForTenant(ctx, tenant, 1); err != nil || len(capped) != 1 {
		t.Fatalf("capped latest = %+v err=%v", capped, err)
	}

	// DSAR export includes the revision snapshots.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export tenant data: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.TenantPolicyRevisions, &exported); err != nil {
		t.Fatalf("decode exported revisions: %v (%s)", err, string(exp.TenantPolicyRevisions))
	}
	if len(exported) < 2 {
		t.Fatalf("exported revisions = %d, want at least 2", len(exported))
	}
}
