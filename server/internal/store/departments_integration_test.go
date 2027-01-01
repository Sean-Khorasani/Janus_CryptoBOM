package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Live-DB check for schema 85 department hierarchy, tenancy and DSAR.
func TestDepartmentsStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("dept-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("dept-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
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
		Description: "Core engineering", Manager: "alice", CostCenter: "CC-100",
		CreatedBy: "admin", UpdatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	child, err := pg.CreateDepartment(ctx, &Department{
		TenantID: tenant, ParentID: root.DepartmentID, Code: "platform",
		Name: "Platform", Manager: "bob", CreatedBy: "admin", UpdatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("create child: %v", err)
	}
	otherRoot, err := pg.CreateDepartment(ctx, &Department{
		TenantID: other, Code: "eng", Name: "Other Engineering",
		CreatedBy: "bob", UpdatedBy: "bob",
	})
	if err != nil {
		t.Fatalf("create other root: %v", err)
	}
	if _, err := pg.CreateDepartment(ctx, &Department{
		TenantID: tenant, Code: "eng", Name: "Duplicate code",
		CreatedBy: "admin", UpdatedBy: "admin",
	}); err == nil {
		t.Fatal("expected duplicate tenant/code error")
	}

	list, err := pg.ListDepartments(ctx, tenant)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %+v err=%v", list, err)
	}
	if _, err := pg.GetDepartment(ctx, other, root.DepartmentID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err=%v", err)
	}
	if _, err := pg.UpdateDepartment(ctx, &Department{
		TenantID: other, DepartmentID: root.DepartmentID, Code: "hijack",
		Name: "Hijack", UpdatedBy: "mallory",
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant update err=%v", err)
	}
	if deleted, err := pg.DeleteDepartment(ctx, other, root.DepartmentID); err != nil || deleted {
		t.Fatalf("cross-tenant delete = %v err=%v", deleted, err)
	}
	if _, err := pg.DeleteDepartment(ctx, tenant, root.DepartmentID); err == nil {
		t.Fatal("expected delete parent with child to fail due to foreign key")
	}
	updated, err := pg.UpdateDepartment(ctx, &Department{
		TenantID: tenant, DepartmentID: child.DepartmentID, ParentID: root.DepartmentID,
		Code: "platform", Name: "Platform Engineering", Manager: "carol",
		CostCenter: "CC-200", UpdatedBy: "admin",
	})
	if err != nil || updated.Name != "Platform Engineering" || updated.Manager != "carol" || updated.ParentID != root.DepartmentID || updated.CreatedBy != "admin" {
		t.Fatalf("updated = %+v err=%v", updated, err)
	}

	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.Departments, &rows); err != nil || len(rows) != 2 {
		t.Fatalf("exported departments = %s err=%v", string(exp.Departments), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["departments"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	remaining, err := pg.GetDepartment(ctx, other, otherRoot.DepartmentID)
	if err != nil || remaining.Code != "eng" || remaining.Name != "Other Engineering" {
		t.Fatalf("other tenant department = %+v err=%v", remaining, err)
	}
	if deleted, err := pg.DeleteDepartment(ctx, other, otherRoot.DepartmentID); err != nil || !deleted {
		t.Fatalf("delete other = %v err=%v", deleted, err)
	}
}
