package store

import (
	"context"
	"encoding/json"
	"testing"
)

// Live-DB check for schema 75 tenant-shared saved findings views, isolation,
// DSAR export and purge. Skips unless JANUS_TEST_DATABASE_URL is set.
func TestFindingSavedViewsStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := "savedviews-live-acme"
	other := "savedviews-live-beta"
	cleanup := func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM finding_saved_views WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	}
	cleanup()
	t.Cleanup(cleanup)
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: "Saved Views Live"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: other, Name: "Saved Views Other"}); err != nil {
		t.Fatalf("create other tenant: %v", err)
	}

	created, err := pg.UpsertFindingSavedView(ctx, &FindingSavedView{
		TenantID: tenant, Name: "Critical RSA", Search: "rsa", SlaOnly: true,
		MinConfidence: 0.7, SortCol: "severity", SortDir: "desc",
	}, "op-live")
	if err != nil {
		t.Fatalf("upsert view: %v", err)
	}
	if created.ViewID == "" || created.TenantID != tenant || created.Name != "Critical RSA" ||
		created.Search != "rsa" || !created.SlaOnly || created.MinConfidence != 0.7 ||
		created.SortCol != "severity" || created.SortDir != "desc" || created.UpdatedBy != "op-live" {
		t.Fatalf("created view = %+v", created)
	}

	updated, err := pg.UpsertFindingSavedView(ctx, &FindingSavedView{
		TenantID: tenant, Name: "Critical RSA", Search: "sha-1",
		MinConfidence: 0.5, SortCol: "algorithm", SortDir: "asc",
	}, "admin-live")
	if err != nil {
		t.Fatalf("update view: %v", err)
	}
	if updated.ViewID != created.ViewID || updated.Search != "sha-1" || updated.SlaOnly ||
		updated.MinConfidence != 0.5 || updated.SortCol != "algorithm" || updated.SortDir != "asc" ||
		updated.UpdatedBy != "admin-live" {
		t.Fatalf("updated view = %+v", updated)
	}

	sameNameOther, err := pg.UpsertFindingSavedView(ctx, &FindingSavedView{
		TenantID: other, Name: "Critical RSA", Search: "other",
	}, "op-live")
	if err != nil {
		t.Fatalf("upsert other tenant: %v", err)
	}
	if sameNameOther.ViewID == created.ViewID {
		t.Fatalf("cross-tenant upsert reused view id %q", created.ViewID)
	}

	list, err := pg.ListFindingSavedViews(ctx, tenant)
	if err != nil || len(list) != 1 || list[0].ViewID != created.ViewID || list[0].Search != "sha-1" {
		t.Fatalf("tenant list = %+v err=%v", list, err)
	}
	if deleted, err := pg.DeleteFindingSavedView(ctx, other, created.ViewID); err != nil || deleted {
		t.Fatalf("cross-tenant delete = %v err=%v", deleted, err)
	}

	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.FindingSavedViews, &rows); err != nil {
		t.Fatalf("decode exported saved views: %v (%s)", err, string(exp.FindingSavedViews))
	}
	if len(rows) != 1 || rows[0]["view_id"] != created.ViewID || rows[0]["name"] != "Critical RSA" {
		t.Fatalf("exported saved views = %+v", rows)
	}

	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if counts["finding_saved_views"] != 1 {
		t.Fatalf("purge finding_saved_views = %d, want 1", counts["finding_saved_views"])
	}
	otherList, err := pg.ListFindingSavedViews(ctx, other)
	if err != nil || len(otherList) != 1 || otherList[0].ViewID != sameNameOther.ViewID {
		t.Fatalf("other tenant after purge = %+v err=%v", otherList, err)
	}
	if deleted, err := pg.DeleteFindingSavedView(ctx, other, sameNameOther.ViewID); err != nil || !deleted {
		t.Fatalf("delete other view = %v err=%v", deleted, err)
	}
}
