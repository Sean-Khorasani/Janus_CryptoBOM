package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// Live-DB check for schema 80 mitigation windows, overlap filters and DSAR.
func TestMitigationWindowsStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("mitigation-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("mitigation-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM mitigation_windows WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	base := time.Date(2027, 2, 1, 10, 0, 0, 0, time.UTC)
	w1, err := pg.CreateMitigationWindow(ctx, &MitigationWindow{
		TenantID: tenant, Label: "Migration wave 1", Description: "TLS rollout",
		StartsAt: base, EndsAt: base.Add(4 * time.Hour), CreatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create w1: %v", err)
	}
	_, err = pg.CreateMitigationWindow(ctx, &MitigationWindow{
		TenantID: tenant, Label: "Migration wave 2",
		StartsAt: base.AddDate(0, 1, 0), EndsAt: base.AddDate(0, 1, 0).Add(2 * time.Hour), CreatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create w2: %v", err)
	}
	if _, err := pg.CreateMitigationWindow(ctx, &MitigationWindow{
		TenantID: other, Label: "Other", StartsAt: base, EndsAt: base.Add(time.Hour), CreatedBy: "bob",
	}); err != nil {
		t.Fatalf("create other: %v", err)
	}
	all, err := pg.ListMitigationWindows(ctx, tenant, nil, nil)
	if err != nil || len(all) != 2 {
		t.Fatalf("list all = %+v err=%v", all, err)
	}
	from := base.Add(2 * time.Hour)
	to := base.Add(3 * time.Hour)
	overlap, err := pg.ListMitigationWindows(ctx, tenant, &from, &to)
	if err != nil || len(overlap) != 1 || overlap[0].WindowID != w1.WindowID {
		t.Fatalf("overlap = %+v err=%v", overlap, err)
	}
	if deleted, err := pg.DeleteMitigationWindow(ctx, other, w1.WindowID); err != nil || deleted {
		t.Fatalf("cross-tenant delete = %v err=%v", deleted, err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.MitigationWindows, &rows); err != nil || len(rows) != 2 {
		t.Fatalf("exported windows = %s err=%v", string(exp.MitigationWindows), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["mitigation_windows"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	otherList, err := pg.ListMitigationWindows(ctx, other, nil, nil)
	if err != nil || len(otherList) != 1 {
		t.Fatalf("other tenant windows = %+v err=%v", otherList, err)
	}
}
