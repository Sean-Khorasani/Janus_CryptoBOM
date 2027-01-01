package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Live-DB check for schema 86 asset->department assignment, registry export
// department IDs and department rollup counts.
func TestAssetDepartmentCountsAndAssignmentLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("assetdept-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("assetdept-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM departments WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	root, err := pg.CreateDepartment(ctx, &Department{
		TenantID: tenant, Code: "eng", Name: "Engineering",
		CreatedBy: "admin", UpdatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("create department: %v", err)
	}
	if _, err := pg.CreateDepartment(ctx, &Department{
		TenantID: other, Code: "eng", Name: "Other", CreatedBy: "admin", UpdatedBy: "admin",
	}); err != nil {
		t.Fatalf("create other department: %v", err)
	}
	seedAsset := func(tenantID, host, findingID string, severity int, status string) error {
		if _, err := pg.pool.Exec(ctx, `INSERT INTO assets
(host_uuid, tenant_id, hostname, os_name, os_version, arch, execution_mode)
VALUES ($1,$2,$3,'Linux','6','x86_64',1)`, host, tenantID, host); err != nil {
			return err
		}
		telemetry := host + "-tel"
		if _, err := pg.pool.Exec(ctx, `INSERT INTO telemetry_payloads
(telemetry_id, host_uuid, scan_started, scan_finished, component_count, finding_count, network_observation_count, payload)
VALUES ($1,$2,now(),now(),0,1,0,'{}'::jsonb)`, telemetry, host); err != nil {
			return err
		}
		if findingID == "" {
			return nil
		}
		_, err := pg.pool.Exec(ctx, `INSERT INTO crypto_findings
(finding_id, telemetry_id, host_uuid, severity, title, description, asset_ref, algorithm, policy_rule_id, migration_profile, status)
VALUES ($1,$2,$3,$4,'Case finding','desc',$5,'RSA','JANUS-1','pqc',$6)`,
			findingID, telemetry, host, severity, host+"-ref", status)
		return err
	}
	if err := seedAsset(tenant, tenant+"-a1", tenant+"-f1", 5, "open"); err != nil {
		t.Fatalf("seed a1: %v", err)
	}
	if err := seedAsset(tenant, tenant+"-a2", tenant+"-f2", 2, "remediated"); err != nil {
		t.Fatalf("seed a2: %v", err)
	}
	if err := seedAsset(tenant, tenant+"-a3", tenant+"-f3", 5, "open"); err != nil {
		t.Fatalf("seed a3: %v", err)
	}
	if err := seedAsset(other, other+"-a1", other+"-f1", 5, "open"); err != nil {
		t.Fatalf("seed other: %v", err)
	}

	meta1 := &AssetMetadata{
		HostUUID: tenant + "-a1", Owner: "alice", BusinessService: "payments",
		Criticality: "high", Tags: []string{"prod"}, LifecycleStatus: "active",
		DepartmentID: root.DepartmentID,
	}
	meta2 := &AssetMetadata{
		HostUUID: tenant + "-a2", Owner: "bob", BusinessService: "checkout",
		Criticality: "medium", Tags: []string{}, LifecycleStatus: "active",
		DepartmentID: root.DepartmentID,
	}
	for _, m := range []*AssetMetadata{meta1, meta2} {
		if err := pg.UpsertAssetMetadata(ctx, m, "admin"); err != nil {
			t.Fatalf("upsert metadata: %v", err)
		}
	}
	got, err := pg.GetAssetMetadata(ctx, tenant+"-a1")
	if err != nil || got.DepartmentID != root.DepartmentID {
		t.Fatalf("get metadata = %+v err=%v", got, err)
	}
	listed, err := pg.ListAssetMetadataForTenant(ctx, tenant)
	if err != nil || len(listed) != 2 {
		t.Fatalf("listed metadata = %+v err=%v", listed, err)
	}
	for _, m := range listed {
		if m.DepartmentID != root.DepartmentID {
			t.Fatalf("listed metadata department = %+v", m)
		}
	}
	registry, err := pg.ListRegistryAssetsForTenant(ctx, tenant)
	if err != nil || len(registry) != 3 {
		t.Fatalf("registry = %+v err=%v", registry, err)
	}
	registryDept := map[string]string{}
	for _, r := range registry {
		registryDept[r.HostUUID] = r.DepartmentID
	}
	if registryDept[tenant+"-a1"] != root.DepartmentID || registryDept[tenant+"-a2"] != root.DepartmentID || registryDept[tenant+"-a3"] != "" {
		t.Fatalf("registry departments = %+v", registryDept)
	}

	counts, err := pg.AssetDepartmentCounts(ctx, tenant)
	if err != nil {
		t.Fatalf("counts: %v", err)
	}
	byDept := map[string]DepartmentAssetCount{}
	for _, c := range counts {
		byDept[c.DepartmentID] = c
	}
	deptCount := byDept[root.DepartmentID]
	if deptCount.Assets != 2 || deptCount.OpenFindings != 1 || deptCount.CriticalFindings != 1 || deptCount.HighFindings != 0 {
		t.Fatalf("department count = %+v", deptCount)
	}
	unassigned := byDept[""]
	if unassigned.Assets != 1 || unassigned.OpenFindings != 1 || unassigned.CriticalFindings != 1 || unassigned.HighFindings != 0 {
		t.Fatalf("unassigned count = %+v", unassigned)
	}

	// Clearing assignment works and DSAR export includes the asset metadata rows.
	meta2.DepartmentID = ""
	if err := pg.UpsertAssetMetadata(ctx, meta2, "admin"); err != nil {
		t.Fatalf("clear department: %v", err)
	}
	cleared, err := pg.GetAssetMetadata(ctx, tenant+"-a2")
	if err != nil || cleared.DepartmentID != "" {
		t.Fatalf("cleared metadata = %+v err=%v", cleared, err)
	}
	if _, err := pg.DeleteAssetMetadata(ctx, tenant+"-a1", "admin"); err != nil {
		t.Fatalf("delete metadata: %v", err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if len(exp.AssetMetadata) == 0 {
		t.Fatal("empty asset metadata export")
	}
}
