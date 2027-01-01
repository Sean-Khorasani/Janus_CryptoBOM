package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB smoke for tenant-scoped global search and the trigram indexes added
// in schema migration 66. Skips unless JANUS_TEST_DATABASE_URL is set.
func TestSearchTenantTrigramIndexesAndIsolationLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "search-live-" + suffix
	otherTenant := tenant + "-other"
	host := "search-host-" + suffix
	otherHost := "other-needle-host-" + suffix

	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id IN ($1,$2)`, tenant, otherTenant)
	})

	for _, reg := range []struct {
		host, name, tenant string
	}{
		{host, "search-needle-host-" + suffix, tenant},
		{otherHost, "other-needle-host-" + suffix, otherTenant},
	} {
		if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
			HostUuid: reg.host, Hostname: reg.name, OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
		}, "127.0.0.1", reg.tenant); err != nil {
			t.Fatalf("upsert agent %s: %v", reg.host, err)
		}
	}
	if err := pg.UpsertAssetMetadata(ctx, &AssetMetadata{
		HostUUID: host, Owner: "Alice Needle", BusinessService: "payments needle",
		Criticality: "high", Tags: []string{"prod", "needle-tag"}, LifecycleStatus: "active",
	}, "tester"); err != nil {
		t.Fatalf("upsert asset metadata: %v", err)
	}
	payload := &pb.CbomTelemetryPayload{
		TelemetryId:      "search-tel-" + suffix,
		HostUuid:         host,
		ScanStartedUnix:  time.Now().Add(-2 * time.Minute).Unix(),
		ScanFinishedUnix: time.Now().Add(-time.Minute).Unix(),
		Components: []*pb.CbomComponent{{
			BomRef: "pkg:needle-crypto-" + suffix + "@1.2.3", Name: "needle-crypto-lib-" + suffix, Version: "1.2.3",
			ComponentType: "library", FilePath: "/opt/needle/lib" + suffix + ".so",
		}},
		Findings: []*pb.CryptoFinding{{
			FindingId: "search-finding-" + suffix, Severity: int32(pb.RiskSeverityHigh),
			Title: "Needle quantum risk " + suffix, Description: "search needle description " + suffix,
			AssetRef: "file:needle-" + suffix + ".go", Algorithm: "RSA-2048",
			PolicyRuleId: "JANUS-NEEDLE-" + suffix, MigrationProfile: "needle-migration",
		}},
	}
	if err := pg.InsertTelemetry(ctx, payload); err != nil {
		t.Fatalf("insert telemetry: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `INSERT INTO tls_certificates (cert_id, host_uuid, target, subject, issuer, cipher_suite, not_after)
VALUES ($1, $2, $3, $4, $5, 'TLS_AES_256_GCM_SHA384', now() + interval '30 days')`,
		"search-cert-"+suffix, host, "needle.example:"+suffix, "CN=needle.example.test", "Needle Test CA"); err != nil {
		t.Fatalf("insert tls cert: %v", err)
	}

	// Seed a larger fleet for the same tenant to exercise the indexed path.
	if _, err := pg.pool.Exec(ctx, `
INSERT INTO assets (host_uuid, hostname, os_name, os_version, arch, execution_mode, tenant_id)
SELECT $1 || '-bulk-' || i, 'bulk-host-' || i, 'linux', '24.04', 'x86_64', 1, $2
FROM generate_series(1, 2000) AS i
ON CONFLICT (host_uuid) DO NOTHING`, suffix, tenant); err != nil {
		t.Fatalf("seed bulk assets: %v", err)
	}

	start := time.Now()
	res, err := pg.SearchTenant(ctx, tenant, "needle", 20)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("search tenant: %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("search over 2000 assets took %s, want < 5s", elapsed)
	}
	t.Logf("SearchTenant over 2000+ assets took %s", elapsed)
	if len(res.Assets) != 1 || res.Assets[0].ID != host || res.Assets[0].Title != "search-needle-host-"+suffix ||
		res.Assets[0].LifecycleStatus != "active" || !strings.Contains(res.Assets[0].Subtitle, "Alice Needle") {
		t.Fatalf("asset hits = %+v", res.Assets)
	}
	if !strings.Contains(strings.Join(res.Assets[0].Tags, ","), "needle-tag") {
		t.Fatalf("asset metadata tags = %+v", res.Assets[0].Tags)
	}
	if len(res.Findings) != 1 || res.Findings[0].HostUUID != host || !strings.Contains(res.Findings[0].Title, "Needle quantum risk") {
		t.Fatalf("finding hits = %+v", res.Findings)
	}
	if len(res.Components) != 1 || res.Components[0].HostUUID != host || !strings.Contains(res.Components[0].Title, "needle-crypto-lib") {
		t.Fatalf("component hits = %+v", res.Components)
	}
	if len(res.Certificates) != 1 || res.Certificates[0].HostUUID != host || !strings.Contains(res.Certificates[0].Title, "needle.example.test") {
		t.Fatalf("certificate hits = %+v", res.Certificates)
	}
	for _, hits := range [][]SearchHit{res.Assets, res.Findings, res.Components, res.Certificates} {
		for _, h := range hits {
			if h.HostUUID == otherHost {
				t.Fatalf("search leaked other-tenant asset: %+v", h)
			}
		}
	}

	// Other tenant sees only its own matching asset.
	otherRes, err := pg.SearchTenant(ctx, otherTenant, "needle", 20)
	if err != nil {
		t.Fatalf("search other tenant: %v", err)
	}
	if len(otherRes.Assets) != 1 || otherRes.Assets[0].ID != otherHost {
		t.Fatalf("other tenant asset hits = %+v", otherRes.Assets)
	}

	// LIKE metacharacters are escaped (no wildcard dump of every row).
	escaped, err := pg.SearchTenant(ctx, tenant, "%", 20)
	if err != nil {
		t.Fatalf("search escaped percent: %v", err)
	}
	if escaped.Total != 0 {
		t.Fatalf("query %% matched %d rows, want 0 (metacharacters escaped)", escaped.Total)
	}

	// Refresh planner statistics after seeding so plans reflect the larger fleet.
	if _, err := pg.pool.Exec(ctx, `ANALYZE assets, asset_metadata, crypto_findings, scan_components, tls_certificates`); err != nil {
		t.Fatalf("analyze tables: %v", err)
	}

	// Query plans use the trigram indexes when sequential scans are discouraged.
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin plan tx: %v", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatalf("disable seqscan: %v", err)
	}
	expectedIndexes := []string{
		"idx_assets_hostname_trgm", "idx_findings_title_trgm", "idx_components_name_trgm",
		"idx_tls_certs_subject_trgm", "idx_asset_metadata_owner_trgm", "idx_asset_metadata_service_trgm",
	}
	for _, idx := range expectedIndexes {
		var exists bool
		if err := pg.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname='public' AND indexname=$1)`, idx).Scan(&exists); err != nil {
			t.Fatalf("check index %s: %v", idx, err)
		}
		if !exists {
			t.Fatalf("trigram index %s missing", idx)
		}
	}
	plans := []struct {
		sql   string
		index string
	}{
		{`EXPLAIN SELECT host_uuid FROM assets WHERE hostname ILIKE '%needle%'`, "idx_assets_hostname_trgm"},
		{`EXPLAIN SELECT finding_id FROM crypto_findings WHERE title ILIKE '%needle%'`, "idx_findings_title_trgm"},
		{`EXPLAIN SELECT bom_ref FROM scan_components WHERE name ILIKE '%needle%'`, "idx_components_name_trgm"},
		{`EXPLAIN SELECT cert_id FROM tls_certificates WHERE subject ILIKE '%needle%'`, "idx_tls_certs_subject_trgm"},
		{`EXPLAIN SELECT host_uuid FROM asset_metadata WHERE owner ILIKE '%needle%'`, "idx_asset_metadata_owner_trgm"},
	}
	for _, tc := range plans {
		var planLines []string
		rows, err := tx.Query(ctx, tc.sql)
		if err != nil {
			t.Fatalf("explain %s: %v", tc.index, err)
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				t.Fatalf("scan plan %s: %v", tc.index, err)
			}
			planLines = append(planLines, line)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatalf("plan rows %s: %v", tc.index, err)
		}
		plan := strings.Join(planLines, "\n")
		if !strings.Contains(plan, tc.index) {
			t.Fatalf("plan did not use %s:\n%s", tc.index, plan)
		}
	}
}
