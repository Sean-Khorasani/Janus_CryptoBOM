package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Live-DB check for findings department scoping: FindingsPaginated subtree
// filtering and FindingDepartmentID resolution including unassigned/missing.
func TestFindingsDepartmentScopeStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "findingscope-live-" + suffix
	other := "findingscope-other-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM departments WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	root, err := pg.CreateDepartment(ctx, &Department{TenantID: tenant, Code: "eng", Name: "Engineering", CreatedBy: "admin", UpdatedBy: "admin"})
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	child, err := pg.CreateDepartment(ctx, &Department{TenantID: tenant, ParentID: root.DepartmentID, Code: "platform", Name: "Platform", CreatedBy: "admin", UpdatedBy: "admin"})
	if err != nil {
		t.Fatalf("create child: %v", err)
	}
	sales, err := pg.CreateDepartment(ctx, &Department{TenantID: tenant, Code: "sales", Name: "Sales", CreatedBy: "admin", UpdatedBy: "admin"})
	if err != nil {
		t.Fatalf("create sales: %v", err)
	}
	seedFinding := func(tenantID, host, findingID string, severity int, deptID string) {
		t.Helper()
		if _, err := pg.pool.Exec(ctx, `INSERT INTO assets
(host_uuid, tenant_id, hostname, os_name, os_version, arch, execution_mode)
VALUES ($1,$2,$3,'Linux','6','x86_64',1)`, host, tenantID, host); err != nil {
			t.Fatalf("insert asset %s: %v", host, err)
		}
		telemetry := host + "-tel"
		if _, err := pg.pool.Exec(ctx, `INSERT INTO telemetry_payloads
(telemetry_id, host_uuid, scan_started, scan_finished, component_count, finding_count, network_observation_count, payload)
VALUES ($1,$2,now(),now(),0,1,0,'{}'::jsonb)`, telemetry, host); err != nil {
			t.Fatalf("insert telemetry %s: %v", host, err)
		}
		if _, err := pg.pool.Exec(ctx, `INSERT INTO crypto_findings
(finding_id, telemetry_id, host_uuid, severity, title, description, asset_ref, algorithm, policy_rule_id, migration_profile, status)
VALUES ($1,$2,$3,$4,'Scoped finding','desc',$5,'RSA','JANUS-1','pqc','open')`,
			findingID, telemetry, host, severity, host+"-ref"); err != nil {
			t.Fatalf("insert finding %s: %v", findingID, err)
		}
		if deptID != "" {
			if err := pg.UpsertAssetMetadata(ctx, &AssetMetadata{
				HostUUID: host, Owner: "owner", Criticality: "medium",
				Tags: []string{}, LifecycleStatus: "active", DepartmentID: deptID,
			}, "admin"); err != nil {
				t.Fatalf("upsert metadata %s: %v", host, err)
			}
		}
	}
	seedFinding(tenant, tenant+"-root-host", tenant+"-f-root", 5, root.DepartmentID)
	seedFinding(tenant, tenant+"-child-host", tenant+"-f-child", 4, child.DepartmentID)
	seedFinding(tenant, tenant+"-sales-host", tenant+"-f-sales", 3, sales.DepartmentID)
	seedFinding(tenant, tenant+"-unassigned-host", tenant+"-f-unassigned", 2, "")
	seedFinding(other, other+"-host", other+"-f-other", 5, "")

	ids := func(findings []Finding) map[string]bool {
		out := map[string]bool{}
		for _, f := range findings {
			out[f.FindingID] = true
		}
		return out
	}
	all, total, err := pg.FindingsPaginated(ctx, QueryParams{Limit: 50, TenantID: tenant})
	if err != nil || total != 4 || len(all) != 4 || !ids(all)[tenant+"-f-root"] || !ids(all)[tenant+"-f-child"] || !ids(all)[tenant+"-f-sales"] || !ids(all)[tenant+"-f-unassigned"] {
		t.Fatalf("unscoped findings = %+v total=%d err=%v", all, total, err)
	}
	scoped, total, err := pg.FindingsPaginated(ctx, QueryParams{
		Limit: 50, TenantID: tenant, DepartmentIDs: []string{root.DepartmentID, child.DepartmentID},
	})
	if err != nil || total != 2 || len(scoped) != 2 || !ids(scoped)[tenant+"-f-root"] || !ids(scoped)[tenant+"-f-child"] {
		t.Fatalf("root+child scoped findings = %+v total=%d err=%v", scoped, total, err)
	}
	salesScoped, total, err := pg.FindingsPaginated(ctx, QueryParams{
		Limit: 50, TenantID: tenant, DepartmentIDs: []string{sales.DepartmentID},
	})
	if err != nil || total != 1 || len(salesScoped) != 1 || !ids(salesScoped)[tenant+"-f-sales"] {
		t.Fatalf("sales scoped findings = %+v total=%d err=%v", salesScoped, total, err)
	}
	none, total, err := pg.FindingsPaginated(ctx, QueryParams{
		Limit: 50, TenantID: tenant, DepartmentIDs: []string{"00000000-0000-0000-0000-000000000000"},
	})
	if err != nil || total != 0 || len(none) != 0 {
		t.Fatalf("unknown department findings = %+v total=%d err=%v", none, total, err)
	}
	for findingID, want := range map[string]string{
		tenant + "-f-root":       root.DepartmentID,
		tenant + "-f-child":      child.DepartmentID,
		tenant + "-f-sales":      sales.DepartmentID,
		tenant + "-f-unassigned": "",
	} {
		got, err := pg.FindingDepartmentID(ctx, findingID)
		if err != nil || got != want {
			t.Fatalf("FindingDepartmentID(%s) = %q err=%v, want %q", findingID, got, err, want)
		}
	}
	if _, err := pg.FindingDepartmentID(ctx, tenant+"-missing"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing FindingDepartmentID err = %v, want ErrNoRows", err)
	}
	if owner, err := pg.FindingTenant(ctx, other+"-f-other"); err != nil || owner != other {
		t.Fatalf("cross-tenant FindingTenant = %q err=%v", owner, err)
	}
}
