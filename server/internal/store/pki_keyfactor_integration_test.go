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

// Live-DB check for schema 103 Keyfactor PKI config provider/username,
// certificate inventory, tenant isolation and DSAR export/purge.
func TestKeyfactorPKIInventoryStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("keyfactor-live-%d", suffix)
	other := fmt.Sprintf("keyfactor-other-%d", suffix)
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_pki_certificates WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_pki_configs WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	saved, err := pg.UpsertTenantPKIConfig(ctx, &TenantPKIConfig{
		TenantID: tenant, Provider: "keyfactor", BaseURL: "https://keyfactor.example.com",
		Username: "svc-janus", TokenCiphertext: "v1:keyfactor-password", UpdatedBy: "admin",
	})
	if err != nil || saved.Provider != "keyfactor" || saved.Username != "svc-janus" ||
		saved.Mount != "" || saved.Role != "" || saved.BaseURL != "https://keyfactor.example.com" ||
		saved.TokenCiphertext != "v1:keyfactor-password" || saved.UpdatedAt.IsZero() {
		t.Fatalf("upsert Keyfactor config = %+v err=%v", saved, err)
	}
	loaded, err := pg.GetTenantPKIConfig(ctx, tenant)
	if err != nil || loaded.Provider != "keyfactor" || loaded.Username != "svc-janus" ||
		loaded.Mount != "" || loaded.TokenCiphertext != "v1:keyfactor-password" {
		t.Fatalf("get Keyfactor config = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetTenantPKIConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant PKI config err = %v, want ErrNoRows", err)
	}
	nb := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	na := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	revoked := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	syncedAt := time.Now().UTC().Truncate(time.Microsecond)
	if err := pg.ReplaceTenantPKICertificates(ctx, tenant, "keyfactor", []TenantPKICertificate{
		{SerialNumber: "K1AA", CommonName: "edge.example", Subject: "CN=edge.example",
			Issuer: "CN=Keyfactor Test CA", NotBefore: &nb, NotAfter: &na},
		{SerialNumber: "K2BB", CommonName: "old.example", RevokedAt: &revoked},
	}, syncedAt); err != nil {
		t.Fatalf("replace Keyfactor certificates: %v", err)
	}
	if err := pg.RecordTenantPKIInventorySync(ctx, tenant, "synced", "", 2, syncedAt); err != nil {
		t.Fatalf("record Keyfactor inventory sync: %v", err)
	}
	list, err := pg.ListTenantPKICertificates(ctx, tenant, "keyfactor")
	if err != nil || len(list) != 2 || list[0].Provider != "keyfactor" || list[1].SerialNumber != "K2BB" ||
		list[1].RevokedAt == nil || !list[1].RevokedAt.Equal(revoked) {
		t.Fatalf("listed Keyfactor certificates = %+v err=%v", list, err)
	}
	if vaultList, err := pg.ListTenantPKICertificates(ctx, tenant, "vault"); err != nil || len(vaultList) != 0 {
		t.Fatalf("vault-filtered certificates = %+v err=%v", vaultList, err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exportedConfigs []map[string]any
	if err := json.Unmarshal(exp.TenantPKIConfigs, &exportedConfigs); err != nil || len(exportedConfigs) != 1 {
		t.Fatalf("exported PKI configs = %s err=%v", string(exp.TenantPKIConfigs), err)
	}
	if _, leaked := exportedConfigs[0]["token_ciphertext"]; leaked {
		t.Fatalf("export leaked Keyfactor token ciphertext: %+v", exportedConfigs[0])
	}
	if exportedConfigs[0]["provider"] != "keyfactor" || exportedConfigs[0]["username"] != "svc-janus" {
		t.Fatalf("exported Keyfactor config = %+v", exportedConfigs[0])
	}
	var exportedCerts []map[string]any
	if err := json.Unmarshal(exp.TenantPKICertificates, &exportedCerts); err != nil || len(exportedCerts) != 2 {
		t.Fatalf("exported PKI certificates = %s err=%v", string(exp.TenantPKICertificates), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_pki_configs"] != 1 || counts["tenant_pki_certificates"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetTenantPKIConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("Keyfactor config after purge err = %v, want ErrNoRows", err)
	}
	if list, err := pg.ListTenantPKICertificates(ctx, tenant, ""); err != nil || len(list) != 0 {
		t.Fatalf("Keyfactor certificates after purge = %+v err=%v", list, err)
	}
	// Other tenant data remains untouched until explicitly deleted.
	if _, err := pg.UpsertTenantPKIConfig(ctx, &TenantPKIConfig{
		TenantID: other, Provider: "venafi", BaseURL: "https://api.venafi.cloud",
		TokenCiphertext: "v1:other-venafi-key",
	}); err != nil {
		t.Fatalf("other PKI config: %v", err)
	}
	if remaining, err := pg.GetTenantPKIConfig(ctx, other); err != nil || remaining.Provider != "venafi" {
		t.Fatalf("other PKI config = %+v err=%v", remaining, err)
	}
	if deleted, err := pg.DeleteTenantPKIConfig(ctx, other); err != nil || !deleted {
		t.Fatalf("delete other PKI config = %v err=%v", deleted, err)
	}
}
