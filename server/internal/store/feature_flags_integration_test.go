package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// Live-DB check for per-tenant feature flag persistence and tenant isolation.
func TestTenantFeatureFlagsLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "ff-live-a-" + suffix
	tenantB := "ff-live-b-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_feature_flags WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
	})

	empty, err := pg.GetTenantFeatureFlags(ctx, tenantA)
	if err != nil {
		t.Fatalf("get empty flags: %v", err)
	}
	if empty == nil || len(empty.Flags) != 0 || empty.TenantID != tenantA {
		t.Fatalf("unexpected empty flags: %+v", empty)
	}

	want := map[string]bool{"llm_analysis": false, "scheduled_reports": true, "async_exports": false, "scim_provisioning": true}
	saved, err := pg.SetTenantFeatureFlags(ctx, tenantA, want, "alice")
	if err != nil {
		t.Fatalf("set flags: %v", err)
	}
	if saved.UpdatedBy != "alice" || saved.UpdatedAt.IsZero() || !reflect.DeepEqual(saved.Flags, want) {
		t.Fatalf("unexpected saved flags: %+v", saved)
	}

	got, err := pg.GetTenantFeatureFlags(ctx, tenantA)
	if err != nil {
		t.Fatalf("get flags: %v", err)
	}
	if got.UpdatedBy != "alice" || got.UpdatedAt.IsZero() || !reflect.DeepEqual(got.Flags, want) {
		t.Fatalf("unexpected loaded flags: %+v", got)
	}

	other, err := pg.GetTenantFeatureFlags(ctx, tenantB)
	if err != nil {
		t.Fatalf("get other tenant flags: %v", err)
	}
	if len(other.Flags) != 0 {
		t.Fatalf("tenant flags leaked across tenants: %+v", other)
	}

	updated := map[string]bool{"llm_analysis": true}
	saved2, err := pg.SetTenantFeatureFlags(ctx, tenantA, updated, "bob")
	if err != nil {
		t.Fatalf("update flags: %v", err)
	}
	if saved2.UpdatedBy != "bob" || !reflect.DeepEqual(saved2.Flags, updated) {
		t.Fatalf("unexpected updated flags: %+v", saved2)
	}
	got2, err := pg.GetTenantFeatureFlags(ctx, tenantA)
	if err != nil {
		t.Fatalf("get updated flags: %v", err)
	}
	if !reflect.DeepEqual(got2.Flags, updated) {
		t.Fatalf("updated flags = %+v, want %+v", got2.Flags, updated)
	}
}
