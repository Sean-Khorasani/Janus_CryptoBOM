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

// Live-DB check for schema 82 custom dashboards, JSONB widgets, tenancy and DSAR.
func TestCustomDashboardsStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("dash-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("dash-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM custom_dashboards WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	first, err := pg.CreateCustomDashboard(ctx, &CustomDashboard{
		TenantID: tenant, Name: "Executive board", Description: "Monthly crypto posture",
		Widgets: []DashboardWidget{
			{Type: "overview", Title: "Overview", Width: "full"},
			{Type: "risk_register", Width: "half"},
		},
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create first: %v", err)
	}
	if len(first.Widgets) != 2 || first.Widgets[0].Type != "overview" || first.Widgets[1].Width != "half" {
		t.Fatalf("first widgets = %+v", first.Widgets)
	}
	second, err := pg.CreateCustomDashboard(ctx, &CustomDashboard{
		TenantID: tenant, Name: "Ops view",
		Widgets:   []DashboardWidget{{Type: "remediation", Width: "full"}},
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	otherDash, err := pg.CreateCustomDashboard(ctx, &CustomDashboard{
		TenantID: other, Name: "Other board",
		Widgets:   []DashboardWidget{{Type: "asset_posture"}},
		CreatedBy: "bob", UpdatedBy: "bob",
	})
	if err != nil {
		t.Fatalf("create other: %v", err)
	}
	if _, err := pg.CreateCustomDashboard(ctx, &CustomDashboard{
		TenantID: tenant, Name: "Ops view",
		Widgets:   []DashboardWidget{{Type: "overview"}},
		CreatedBy: "alice", UpdatedBy: "alice",
	}); err == nil {
		t.Fatalf("expected duplicate name constraint error")
	}

	list, err := pg.ListCustomDashboards(ctx, tenant)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %+v err=%v", list, err)
	}
	if _, err := pg.GetCustomDashboard(ctx, other, first.DashboardID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err=%v", err)
	}
	updated, err := pg.UpdateCustomDashboard(ctx, &CustomDashboard{
		TenantID: tenant, DashboardID: first.DashboardID, Name: "Executive board",
		Description: "Updated board", Widgets: []DashboardWidget{
			{Type: "compliance_matrix", Title: "Compliance", Width: "full"},
			{Type: "mitigation_windows", Width: "half"},
			{Type: "posture_trends", Width: "full"},
		},
		UpdatedBy: "carol",
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if len(updated.Widgets) != 3 || updated.Description != "Updated board" || updated.UpdatedBy != "carol" {
		t.Fatalf("updated = %+v", updated)
	}
	afterUpdate, err := pg.ListCustomDashboards(ctx, tenant)
	if err != nil || len(afterUpdate) != 2 || afterUpdate[0].DashboardID != first.DashboardID {
		t.Fatalf("expected updated dashboard first, got %+v err=%v", afterUpdate, err)
	}
	_ = second
	if _, err := pg.UpdateCustomDashboard(ctx, &CustomDashboard{
		TenantID: other, DashboardID: first.DashboardID, Name: "Sneak",
		Widgets: []DashboardWidget{{Type: "overview"}}, UpdatedBy: "mallory",
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant update err=%v", err)
	}
	if deleted, err := pg.DeleteCustomDashboard(ctx, other, first.DashboardID); err != nil || deleted {
		t.Fatalf("cross-tenant delete = %v err=%v", deleted, err)
	}

	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.CustomDashboards, &rows); err != nil || len(rows) != 2 {
		t.Fatalf("exported dashboards = %s err=%v", string(exp.CustomDashboards), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["custom_dashboards"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	otherRemaining, err := pg.GetCustomDashboard(ctx, other, otherDash.DashboardID)
	if err != nil || otherRemaining.Name != "Other board" {
		t.Fatalf("other tenant dashboard = %+v err=%v", otherRemaining, err)
	}
	if deleted, err := pg.DeleteCustomDashboard(ctx, other, otherDash.DashboardID); err != nil || !deleted {
		t.Fatalf("delete other = %v err=%v", deleted, err)
	}
}
