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

// Live-DB check for schema 96 Vault PKI config storage, issuance metadata,
// tenant isolation and DSAR export/purge.
func TestPKIConfigStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("pki-live-%d", suffix)
	other := fmt.Sprintf("pki-other-%d", suffix)
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_pki_configs WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})

	if _, err := pg.GetTenantPKIConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing pki config err = %v, want ErrNoRows", err)
	}
	saved, err := pg.UpsertTenantPKIConfig(ctx, &TenantPKIConfig{
		TenantID: tenant, Provider: "vault", BaseURL: "https://vault.example:8200",
		Mount: "pki_int", Role: "web-server", Namespace: "team-a",
		TokenCiphertext: "v1:vault-token-1", UpdatedBy: "admin",
	})
	if err != nil || saved.Provider != "vault" || saved.Mount != "pki_int" || saved.Role != "web-server" ||
		saved.Namespace != "team-a" || saved.TokenCiphertext != "v1:vault-token-1" || saved.UpdatedAt.IsZero() {
		t.Fatalf("upsert pki config = %+v err=%v", saved, err)
	}
	loaded, err := pg.GetTenantPKIConfig(ctx, tenant)
	if err != nil || loaded.BaseURL != "https://vault.example:8200" || loaded.Role != "web-server" || loaded.TokenCiphertext != "v1:vault-token-1" {
		t.Fatalf("get pki config = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetTenantPKIConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant pki config err = %v, want ErrNoRows", err)
	}

	issuedAt := time.Now().UTC().Truncate(time.Microsecond)
	if err := pg.RecordTenantPKIIssue(ctx, tenant, "error", "vault returned HTTP 500", "", "edge.example", issuedAt); err != nil {
		t.Fatalf("record pki failure: %v", err)
	}
	if err := pg.RecordTenantPKIIssue(ctx, tenant, "issued", "", "1a2b3c", "edge.example", issuedAt.Add(time.Second)); err != nil {
		t.Fatalf("record pki issue: %v", err)
	}
	saved, err = pg.UpsertTenantPKIConfig(ctx, &TenantPKIConfig{
		TenantID: tenant, Provider: "vault", BaseURL: "https://vault.example:8200",
		Mount: "pki", Role: "internal", Namespace: "", TokenCiphertext: "v1:vault-token-2", UpdatedBy: "admin2",
	})
	if err != nil || saved.Role != "internal" || saved.TokenCiphertext != "v1:vault-token-2" ||
		saved.LastIssueStatus != "issued" || saved.LastIssuedSerial != "1a2b3c" ||
		saved.LastIssuedCommonName != "edge.example" || saved.LastIssuedAt == nil {
		t.Fatalf("updated pki config = %+v err=%v", saved, err)
	}

	if _, err := pg.UpsertTenantPKIConfig(ctx, &TenantPKIConfig{
		TenantID: other, Provider: "vault", BaseURL: "https://vault-other.example:8200",
		Mount: "pki", Role: "other", TokenCiphertext: "v1:other-vault-token",
	}); err != nil {
		t.Fatalf("other pki config: %v", err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.TenantPKIConfigs, &exported); err != nil || len(exported) != 1 {
		t.Fatalf("exported pki configs = %s err=%v", string(exp.TenantPKIConfigs), err)
	}
	if _, leaked := exported[0]["token_ciphertext"]; leaked {
		t.Fatalf("export leaked pki token ciphertext: %+v", exported[0])
	}
	if exported[0]["role"] != "internal" || exported[0]["mount"] != "pki" {
		t.Fatalf("exported pki config = %+v", exported[0])
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_pki_configs"] != 1 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetTenantPKIConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("pki config after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.GetTenantPKIConfig(ctx, other); err != nil || remaining.Role != "other" {
		t.Fatalf("other pki config after purge = %+v err=%v", remaining, err)
	}
	if deleted, err := pg.DeleteTenantPKIConfig(ctx, other); err != nil || !deleted {
		t.Fatalf("delete pki config = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteTenantPKIConfig(ctx, other); err != nil || deleted {
		t.Fatalf("second delete pki config = %v err=%v", deleted, err)
	}
}
