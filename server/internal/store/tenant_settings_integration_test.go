package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestTenantSettingsRegionAndConsentLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "settings-live-a-" + suffix
	tenantB := "settings-live-b-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_settings WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
	})

	defaults, err := pg.GetTenantSettings(ctx, tenantA)
	if err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if !defaults.ConsentLLMProcessing || !defaults.ConsentBinaryAnalysis || !defaults.ConsentMemoryScraping || defaults.DataRegion != "" || defaults.APIRateLimitPerMinute != 0 {
		t.Fatalf("unexpected default settings: %+v", defaults)
	}

	in := &TenantSettings{
		DisplayName: "EU SOC", PrimaryColor: "#2f6fed",
		DataRegion: "eu-central-1", ConsentLLMProcessing: false,
		ConsentBinaryAnalysis: false, ConsentMemoryScraping: false,
		APIRateLimitPerMinute: 120,
	}
	if err := pg.UpsertTenantSettings(ctx, tenantA, in, "admin-a"); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	got, err := pg.GetTenantSettings(ctx, tenantA)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.DataRegion != "eu-central-1" || got.APIRateLimitPerMinute != 120 || got.ConsentLLMProcessing || got.ConsentBinaryAnalysis || got.ConsentMemoryScraping || got.UpdatedBy != "admin-a" || got.DisplayName != "EU SOC" {
		t.Fatalf("loaded settings: %+v", got)
	}
	other, err := pg.GetTenantSettings(ctx, tenantB)
	if err != nil {
		t.Fatalf("other tenant: %v", err)
	}
	if !other.ConsentLLMProcessing || !other.ConsentBinaryAnalysis || !other.ConsentMemoryScraping || other.DataRegion != "" || other.DisplayName != "" {
		t.Fatalf("tenant isolation failed: %+v", other)
	}
}
