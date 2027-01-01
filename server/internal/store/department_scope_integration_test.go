package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Live-DB check for schema 104 department-scoped permission groups, scoped
// asset/component queries, FK guard, DSAR export and purge ordering.
func TestDepartmentScopedPermissionGroupsStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "deptscope-live-" + suffix
	other := "deptscope-other-" + suffix
	hosts := []string{
		"deptscope-root-" + suffix, "deptscope-child-" + suffix,
		"deptscope-other-" + suffix, "deptscope-unassigned-" + suffix,
	}
	otherHost := "deptscope-b-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM permission_groups WHERE tenant_id IN ($1,$2)`, tenant, other)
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
		t.Fatalf("create root department: %v", err)
	}
	child, err := pg.CreateDepartment(ctx, &Department{TenantID: tenant, ParentID: root.DepartmentID, Code: "platform", Name: "Platform", CreatedBy: "admin", UpdatedBy: "admin"})
	if err != nil {
		t.Fatalf("create child department: %v", err)
	}
	otherDept, err := pg.CreateDepartment(ctx, &Department{TenantID: tenant, Code: "sales", Name: "Sales", CreatedBy: "admin", UpdatedBy: "admin"})
	if err != nil {
		t.Fatalf("create other department: %v", err)
	}
	spareDept, err := pg.CreateDepartment(ctx, &Department{TenantID: tenant, Code: "spare", Name: "Spare", CreatedBy: "admin", UpdatedBy: "admin"})
	if err != nil {
		t.Fatalf("create spare department: %v", err)
	}
	otherRoot, err := pg.CreateDepartment(ctx, &Department{TenantID: other, Code: "eng", Name: "Other Engineering", CreatedBy: "other", UpdatedBy: "other"})
	if err != nil {
		t.Fatalf("create other tenant department: %v", err)
	}

	// Seed assets and one telemetry component per host.
	scanFinished := time.Date(2027, 4, 5, 6, 7, 8, 0, time.UTC).Unix()
	seedHost := func(tenantID, host, component string) {
		t.Helper()
		if err := pg.UpsertAgent(ctx, &pb.AgentRegistration{
			HostUuid: host, Hostname: host, OsName: "linux", OsVersion: "24.04", Arch: "x86_64", AgentVersion: "test",
		}, "127.0.0.1", tenantID); err != nil {
			t.Fatalf("upsert agent %s: %v", host, err)
		}
		if err := pg.InsertTelemetry(ctx, &pb.CbomTelemetryPayload{
			TelemetryId: host + "-tel", HostUuid: host,
			ScanStartedUnix: scanFinished - 60, ScanFinishedUnix: scanFinished,
			Components: []*pb.CbomComponent{{BomRef: "pkg:" + component, Name: component, Version: "1", ComponentType: "library"}},
		}); err != nil {
			t.Fatalf("insert telemetry %s: %v", host, err)
		}
	}
	seedHost(tenant, hosts[0], "root-component")
	seedHost(tenant, hosts[1], "child-component")
	seedHost(tenant, hosts[2], "other-component")
	seedHost(tenant, hosts[3], "unassigned-component")
	seedHost(other, otherHost, "other-tenant-component")
	for i, dept := range []string{root.DepartmentID, child.DepartmentID, otherDept.DepartmentID} {
		meta := &AssetMetadata{
			HostUUID: hosts[i], Owner: "owner", Criticality: "medium",
			Tags: []string{}, LifecycleStatus: "active", DepartmentID: dept,
		}
		if err := pg.UpsertAssetMetadata(ctx, meta, "admin"); err != nil {
			t.Fatalf("upsert metadata %s: %v", hosts[i], err)
		}
	}

	// Permission group storage/update/isolation/FK guard.
	group, err := pg.CreatePermissionGroup(ctx, &PermissionGroup{
		TenantID: tenant, Name: "Platform Inventory", Description: "Scoped inventory",
		Permissions: []string{"inventory:read"}, DepartmentID: spareDept.DepartmentID, CreatedBy: "admin",
	})
	if err != nil || group.DepartmentID != spareDept.DepartmentID || len(group.Permissions) != 1 {
		t.Fatalf("create scoped group = %+v err=%v", group, err)
	}
	loaded, err := pg.GetPermissionGroup(ctx, tenant, group.GroupID)
	if err != nil || loaded.DepartmentID != spareDept.DepartmentID {
		t.Fatalf("get scoped group = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetPermissionGroup(ctx, other, group.GroupID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant group err = %v, want ErrNoRows", err)
	}
	list, err := pg.ListPermissionGroups(ctx, tenant)
	if err != nil || len(list) != 1 || list[0].DepartmentID != spareDept.DepartmentID {
		t.Fatalf("list scoped groups = %+v err=%v", list, err)
	}
	if n, err := pg.CountPermissionGroupsForDepartment(ctx, tenant, spareDept.DepartmentID); err != nil || n != 1 {
		t.Fatalf("count groups for spare = %d err=%v", n, err)
	}
	if _, err := pg.DeleteDepartment(ctx, tenant, spareDept.DepartmentID); err == nil {
		t.Fatal("expected FK restrict when deleting department used by permission group")
	}
	updated, err := pg.UpdatePermissionGroup(ctx, &PermissionGroup{
		GroupID: group.GroupID, TenantID: tenant, Name: "Platform Inventory", Description: "Scoped inventory",
		Permissions: []string{"inventory:read", "inventory:write"}, DepartmentID: root.DepartmentID,
	})
	if err != nil || updated.DepartmentID != root.DepartmentID || len(updated.Permissions) != 2 {
		t.Fatalf("update scoped group = %+v err=%v", updated, err)
	}
	if n, err := pg.CountPermissionGroupsForDepartment(ctx, tenant, root.DepartmentID); err != nil || n != 1 {
		t.Fatalf("count groups for root = %d err=%v", n, err)
	}
	if n, err := pg.CountPermissionGroupsForDepartment(ctx, tenant, spareDept.DepartmentID); err != nil || n != 0 {
		t.Fatalf("count groups for spare after move = %d err=%v", n, err)
	}
	if deleted, err := pg.DeleteDepartment(ctx, tenant, spareDept.DepartmentID); err != nil || !deleted {
		t.Fatalf("delete unreferenced spare department = %v err=%v", deleted, err)
	}

	// Scoped asset and component queries by department IDs.
	assets, total, err := pg.AssetsPaginated(ctx, FleetQueryParams{
		QueryParams: QueryParams{Limit: 50, TenantID: tenant, DepartmentIDs: []string{root.DepartmentID}},
		TenantID:    tenant,
	})
	if err != nil || total != 1 || len(assets) != 1 || assets[0].HostUUID != hosts[0] {
		t.Fatalf("scoped assets root = %+v total=%d err=%v", assets, total, err)
	}
	assets, total, err = pg.AssetsPaginated(ctx, FleetQueryParams{
		QueryParams: QueryParams{Limit: 50, TenantID: tenant, DepartmentIDs: []string{root.DepartmentID, otherDept.DepartmentID}},
		TenantID:    tenant,
	})
	if err != nil || total != 2 || len(assets) != 2 {
		t.Fatalf("scoped assets root+other = %+v total=%d err=%v", assets, total, err)
	}
	for _, asset := range assets {
		if asset.HostUUID != hosts[0] && asset.HostUUID != hosts[2] {
			t.Fatalf("scoped assets leaked host = %+v", asset)
		}
	}
	assets, total, err = pg.AssetsPaginated(ctx, FleetQueryParams{
		QueryParams: QueryParams{Limit: 50, TenantID: tenant, DepartmentIDs: []string{"00000000-0000-0000-0000-000000000000"}},
		TenantID:    tenant,
	})
	if err != nil || total != 0 || len(assets) != 0 {
		t.Fatalf("scoped assets unknown department = %+v total=%d err=%v", assets, total, err)
	}
	comps, total, err := pg.ComponentsPaginated(ctx, QueryParams{Limit: 50, TenantID: tenant, DepartmentIDs: []string{root.DepartmentID}})
	if err != nil || total != 1 || len(comps) != 1 || comps[0].Name != "root-component" || comps[0].HostUUID != hosts[0] {
		t.Fatalf("scoped components root = %+v total=%d err=%v", comps, total, err)
	}
	comps, total, err = pg.ComponentsPaginated(ctx, QueryParams{Limit: 50, TenantID: tenant, DepartmentIDs: []string{otherDept.DepartmentID}})
	if err != nil || total != 1 || len(comps) != 1 || comps[0].Name != "other-component" {
		t.Fatalf("scoped components other = %+v total=%d err=%v", comps, total, err)
	}
	comps, total, err = pg.ComponentsPaginated(ctx, QueryParams{Limit: 50, TenantID: tenant, DepartmentIDs: []string{"00000000-0000-0000-0000-000000000000"}})
	if err != nil || total != 0 || len(comps) != 0 {
		t.Fatalf("scoped components unknown department = %+v total=%d err=%v", comps, total, err)
	}

	// DSAR export includes department_id and purge succeeds with FK ordering.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exportedGroups []map[string]any
	if err := json.Unmarshal(exp.PermissionGroups, &exportedGroups); err != nil || len(exportedGroups) != 1 {
		t.Fatalf("exported permission groups = %s err=%v", string(exp.PermissionGroups), err)
	}
	if exportedGroups[0]["department_id"] != root.DepartmentID {
		t.Fatalf("exported group department_id = %+v", exportedGroups[0])
	}
	var exportedDepts []map[string]any
	if err := json.Unmarshal(exp.Departments, &exportedDepts); err != nil || len(exportedDepts) != 3 {
		t.Fatalf("exported departments = %s err=%v", string(exp.Departments), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["permission_groups"] != 1 || counts["departments"] != 3 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetPermissionGroup(ctx, tenant, group.GroupID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("group after purge err = %v, want ErrNoRows", err)
	}
	if _, err := pg.GetDepartment(ctx, tenant, root.DepartmentID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("department after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.GetDepartment(ctx, other, otherRoot.DepartmentID); err != nil || remaining.Name != "Other Engineering" {
		t.Fatalf("other tenant department after purge = %+v err=%v", remaining, err)
	}
}
