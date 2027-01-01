package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Live-DB smoke for schema 67 tenant LLM configuration storage and DSAR
// export redaction. Skips unless JANUS_TEST_DATABASE_URL is set.
func TestTenantLLMConfigStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := "llmcfg-live"
	other := "llmcfg-live-other"
	cleanup := func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_llm_configs WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	}
	cleanup()
	t.Cleanup(cleanup)
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: "LLM Config Test"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	if _, err := pg.GetTenantLLMConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("initial get err = %v, want ErrNoRows", err)
	}
	cfg := &TenantLLMConfig{
		TenantID: tenant, Enabled: true, CapabilityMode: "analysis_only",
		BaseURL: "https://provider.example/v1", APIKeyCiphertext: "v1:sealed-secret-ciphertext",
		ModelAnalysis: "analysis-a", ModelRemediation: "remediation-a",
		MaxRequestsPerMinute: 25, MaxTokensPerRequest: 900,
		MaxTokensPerDay: 50000, MaxTokensPerUserPerDay: 10000,
		InputCostPerMillionUSD: 1.25, OutputCostPerMillionUSD: 5, MaxCostUSDPerDay: 50,
		MaxCostUSDPerUserPerDay: 12.5, AirGapped: true,
		ProviderRegion: "eu-central-1", TimeoutSeconds: 40,
	}
	if err := pg.UpsertTenantLLMConfig(ctx, tenant, cfg, "admin"); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	got, err := pg.GetTenantLLMConfig(ctx, tenant)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Enabled != true || got.CapabilityMode != "analysis_only" || got.BaseURL != cfg.BaseURL ||
		got.APIKeyCiphertext != cfg.APIKeyCiphertext || got.ModelAnalysis != "analysis-a" ||
		got.ModelRemediation != "remediation-a" || got.MaxRequestsPerMinute != 25 ||
		got.MaxTokensPerRequest != 900 || got.MaxTokensPerDay != 50000 || got.MaxTokensPerUserPerDay != 10000 ||
		got.InputCostPerMillionUSD != 1.25 || got.OutputCostPerMillionUSD != 5 || got.MaxCostUSDPerDay != 50 ||
		got.MaxCostUSDPerUserPerDay != 12.5 || !got.AirGapped ||
		got.ProviderRegion != "eu-central-1" || got.TimeoutSeconds != 40 || got.UpdatedBy != "admin" {
		t.Fatalf("stored config = %+v", got)
	}
	if _, err := pg.GetTenantLLMConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("other tenant get err = %v, want ErrNoRows", err)
	}

	// DSAR export includes the config row but strips the ciphertext column.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.TenantLLMConfigs, &rows); err != nil {
		t.Fatalf("decode exported configs: %v (%s)", err, string(exp.TenantLLMConfigs))
	}
	if len(rows) != 1 || rows[0]["tenant_id"] != tenant || rows[0]["base_url"] != cfg.BaseURL {
		t.Fatalf("exported configs = %+v", rows)
	}
	if _, present := rows[0]["api_key_ciphertext"]; present {
		t.Fatalf("DSAR export leaked api_key_ciphertext: %+v", rows[0])
	}
	if _, present := rows[0]["api_key"]; present {
		t.Fatalf("DSAR export leaked raw api_key: %+v", rows[0])
	}

	// Update overwrites fields and delete removes the row.
	cfg.Enabled = false
	cfg.CapabilityMode = "disabled"
	cfg.APIKeyCiphertext = ""
	if err := pg.UpsertTenantLLMConfig(ctx, tenant, cfg, "admin2"); err != nil {
		t.Fatalf("update: %v", err)
	}
	got2, err := pg.GetTenantLLMConfig(ctx, tenant)
	if err != nil || got2.Enabled || got2.CapabilityMode != "disabled" || got2.APIKeyCiphertext != "" || got2.UpdatedBy != "admin2" {
		t.Fatalf("updated config = %+v err=%v", got2, err)
	}
	if err := pg.DeleteTenantLLMConfig(ctx, tenant); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := pg.GetTenantLLMConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("get after delete err = %v, want ErrNoRows", err)
	}
}
