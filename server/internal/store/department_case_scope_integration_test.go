package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Live-DB check for department-scoped SOC cases: listing filters (all linked
// findings must be in the department subtree), case scope lookup and
// finding-ID scope validation including mixed/empty/unassigned cases.
func TestCasesDepartmentScopeStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "casescope-live-" + suffix
	other := "casescope-other-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id IN ($1,$2)`, tenant, other)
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
	seedFinding := func(tenantID, host, findingID, deptID string) {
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
VALUES ($1,$2,$3,4,'Scoped case finding','desc',$4,'RSA','JANUS-1','pqc','open')`,
			findingID, telemetry, host, host+"-ref"); err != nil {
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
	seedFinding(tenant, tenant+"-root-host", tenant+"-f-root", root.DepartmentID)
	seedFinding(tenant, tenant+"-child-host", tenant+"-f-child", child.DepartmentID)
	seedFinding(tenant, tenant+"-sales-host", tenant+"-f-sales", sales.DepartmentID)
	seedFinding(tenant, tenant+"-unassigned-host", tenant+"-f-unassigned", "")
	seedFinding(other, other+"-host", other+"-f-other", "")

	mkCase := func(tenantID, title, priority string, findingIDs []string) *SOCCase {
		c, err := pg.CreateSOCCase(ctx, &SOCCase{
			TenantID: tenantID, Title: title, Status: "new", Priority: priority,
			Queue: "triage", FindingIDs: findingIDs, CreatedBy: "alice", UpdatedBy: "alice",
		})
		if err != nil {
			t.Fatalf("create case %s: %v", title, err)
		}
		return c
	}
	caseIn := mkCase(tenant, "Root case", "high", []string{tenant + "-f-root"})
	caseChild := mkCase(tenant, "Child case", "low", []string{tenant + "-f-child"})
	caseSales := mkCase(tenant, "Sales case", "medium", []string{tenant + "-f-sales"})
	caseMixed := mkCase(tenant, "Mixed case", "high", []string{tenant + "-f-root", tenant + "-f-sales"})
	caseEmpty := mkCase(tenant, "Empty case", "medium", nil)
	caseUnassigned := mkCase(tenant, "Unassigned case", "medium", []string{tenant + "-f-unassigned"})
	caseOther := mkCase(other, "Other tenant case", "high", []string{other + "-f-other"})

	// Finding ID scope validation reports missing/out-of-scope/unassigned/cross-tenant.
	outside, err := pg.FindFindingIDsOutsideDepartments(ctx, tenant,
		[]string{tenant + "-f-root", tenant + "-f-child", tenant + "-f-sales", tenant + "-f-unassigned", other + "-f-other", "missing"},
		[]string{root.DepartmentID, child.DepartmentID})
	if err != nil {
		t.Fatalf("outside departments: %v", err)
	}
	wantOutside := map[string]bool{tenant + "-f-sales": true, tenant + "-f-unassigned": true, other + "-f-other": true, "missing": true}
	if len(outside) != len(wantOutside) {
		t.Fatalf("outside IDs = %v, want %v", outside, wantOutside)
	}
	for _, id := range outside {
		if !wantOutside[id] {
			t.Fatalf("unexpected outside ID %q in %v", id, outside)
		}
	}
	if all, err := pg.FindFindingIDsOutsideDepartments(ctx, tenant, []string{tenant + "-f-root"}, nil); err != nil || len(all) != 1 {
		t.Fatalf("empty departments outside = %v err=%v", all, err)
	}
	if none, err := pg.FindFindingIDsOutsideDepartments(ctx, tenant, nil, []string{root.DepartmentID}); err != nil || len(none) != 0 {
		t.Fatalf("empty ids outside = %v err=%v", none, err)
	}

	// Case scope lookup requires all linked findings in the allowed set.
	scopes := []struct {
		name    string
		depts   []string
		wantIDs map[string]bool
	}{
		{"root-child", []string{root.DepartmentID, child.DepartmentID}, map[string]bool{caseIn.CaseID: true, caseChild.CaseID: true}},
		{"sales", []string{sales.DepartmentID}, map[string]bool{caseSales.CaseID: true}},
		{"root-sales", []string{root.DepartmentID, sales.DepartmentID}, map[string]bool{caseIn.CaseID: true, caseSales.CaseID: true, caseMixed.CaseID: true}},
	}
	allCases := []*SOCCase{caseIn, caseChild, caseSales, caseMixed, caseEmpty, caseUnassigned, caseOther}
	for _, sc := range scopes {
		for _, c := range allCases {
			got, err := pg.CaseInDepartmentScope(ctx, tenant, c.CaseID, sc.depts)
			if err != nil {
				t.Fatalf("%s CaseInDepartmentScope %s: %v", sc.name, c.Title, err)
			}
			if got != sc.wantIDs[c.CaseID] {
				t.Fatalf("%s CaseInDepartmentScope %s = %v, want %v", sc.name, c.Title, got, sc.wantIDs[c.CaseID])
			}
		}
	}
	if got, err := pg.CaseInDepartmentScope(ctx, other, caseIn.CaseID, []string{root.DepartmentID}); err != nil || got {
		t.Fatalf("cross-tenant CaseInDepartmentScope = %v err=%v", got, err)
	}
	if got, err := pg.CaseInDepartmentScope(ctx, tenant, "missing-case", []string{root.DepartmentID}); err != nil || got {
		t.Fatalf("missing CaseInDepartmentScope = %v err=%v", got, err)
	}

	// List filtering composes with other filters and excludes mixed/empty/unassigned/cross-tenant.
	ids := func(cases []SOCCase) map[string]bool {
		out := map[string]bool{}
		for _, c := range cases {
			out[c.CaseID] = true
		}
		return out
	}
	listed, err := pg.ListSOCCases(ctx, tenant, SOCCaseFilter{DepartmentIDs: []string{root.DepartmentID, child.DepartmentID}})
	if err != nil || len(listed) != 2 || !ids(listed)[caseIn.CaseID] || !ids(listed)[caseChild.CaseID] {
		t.Fatalf("root+child cases = %+v err=%v", listed, err)
	}
	listed, err = pg.ListSOCCases(ctx, tenant, SOCCaseFilter{DepartmentIDs: []string{root.DepartmentID, sales.DepartmentID}})
	if err != nil || len(listed) != 3 || !ids(listed)[caseIn.CaseID] || !ids(listed)[caseSales.CaseID] || !ids(listed)[caseMixed.CaseID] {
		t.Fatalf("root+sales cases = %+v err=%v", listed, err)
	}
	listed, err = pg.ListSOCCases(ctx, tenant, SOCCaseFilter{DepartmentIDs: []string{root.DepartmentID, child.DepartmentID}, Priority: "high"})
	if err != nil || len(listed) != 1 || listed[0].CaseID != caseIn.CaseID {
		t.Fatalf("root+child high cases = %+v err=%v", listed, err)
	}
	listed, err = pg.ListSOCCases(ctx, tenant, SOCCaseFilter{DepartmentIDs: []string{"00000000-0000-0000-0000-000000000000"}})
	if err != nil || len(listed) != 0 {
		t.Fatalf("unknown department cases = %+v err=%v", listed, err)
	}
	unfiltered, err := pg.ListSOCCases(ctx, tenant, SOCCaseFilter{})
	if err != nil || len(unfiltered) != 6 {
		t.Fatalf("unfiltered tenant cases = %d err=%v", len(unfiltered), err)
	}
}
