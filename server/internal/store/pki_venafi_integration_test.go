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

// Live-DB check for schema 102 Venafi PKI config provider, certificate
// inventory, tenant isolation and DSAR export/purge.
func TestVenafiPKIInventoryStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("venafi-live-%d", suffix)
	other := fmt.Sprintf("venafi-other-%d", suffix)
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
		TenantID: tenant, Provider: "venafi", BaseURL: "https://api.venafi.cloud",
		TokenCiphertext: "v1:venafi-api-key", UpdatedBy: "admin",
	})
	if err != nil || saved.Provider != "venafi" || saved.Mount != "" || saved.Role != "" ||
		saved.BaseURL != "https://api.venafi.cloud" || saved.TokenCiphertext != "v1:venafi-api-key" ||
		saved.UpdatedAt.IsZero() {
		t.Fatalf("upsert Venafi config = %+v err=%v", saved, err)
	}
	loaded, err := pg.GetTenantPKIConfig(ctx, tenant)
	if err != nil || loaded.Provider != "venafi" || loaded.Mount != "" || loaded.TokenCiphertext != "v1:venafi-api-key" {
		t.Fatalf("get Venafi config = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetTenantPKIConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant PKI config err = %v, want ErrNoRows", err)
	}
	nb := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	na := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	syncedAt := time.Now().UTC().Truncate(time.Microsecond)
	if err := pg.ReplaceTenantPKICertificates(ctx, tenant, "venafi", []TenantPKICertificate{
		{SerialNumber: "AA11", CommonName: "edge.example", Subject: "CN=edge.example",
			Issuer: "CN=Venafi Test CA", NotBefore: &nb, NotAfter: &na},
	}, syncedAt); err != nil {
		t.Fatalf("replace Venafi certificates: %v", err)
	}
	if err := pg.RecordTenantPKIInventorySync(ctx, tenant, "synced", "", 1, syncedAt); err != nil {
		t.Fatalf("record Venafi inventory sync: %v", err)
	}
	list, err := pg.ListTenantPKICertificates(ctx, tenant, "venafi")
	if err != nil || len(list) != 1 || list[0].SerialNumber != "AA11" || list[0].Provider != "venafi" ||
		list[0].CommonName != "edge.example" || list[0].Issuer != "CN=Venafi Test CA" ||
		list[0].NotAfter == nil || !list[0].NotAfter.Equal(na) || list[0].CertificatePEM != "" {
		t.Fatalf("listed Venafi certificates = %+v err=%v", list, err)
	}
	if vaultList, err := pg.ListTenantPKICertificates(ctx, tenant, "vault"); err != nil || len(vaultList) != 0 {
		t.Fatalf("vault-filtered certificates = %+v err=%v", vaultList, err)
	}
	if _, err := pg.UpsertTenantPKIConfig(ctx, &TenantPKIConfig{
		TenantID: other, Provider: "vault", BaseURL: "https://vault-other.example:8200",
		Mount: "pki", Role: "other", TokenCiphertext: "v1:other-vault-token",
	}); err != nil {
		t.Fatalf("other PKI config: %v", err)
	}
	if err := pg.ReplaceTenantPKICertificates(ctx, other, "vault", []TenantPKICertificate{
		{SerialNumber: "OTHER1", CommonName: "other.example"},
	}, syncedAt); err != nil {
		t.Fatalf("other PKI certificates: %v", err)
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
		t.Fatalf("export leaked Venafi token ciphertext: %+v", exportedConfigs[0])
	}
	if exportedConfigs[0]["provider"] != "venafi" {
		t.Fatalf("exported Venafi config = %+v", exportedConfigs[0])
	}
	var exportedCerts []map[string]any
	if err := json.Unmarshal(exp.TenantPKICertificates, &exportedCerts); err != nil || len(exportedCerts) != 1 {
		t.Fatalf("exported PKI certificates = %s err=%v", string(exp.TenantPKICertificates), err)
	}
	if exportedCerts[0]["serial_number"] != "AA11" || exportedCerts[0]["provider"] != "venafi" {
		t.Fatalf("exported Venafi certificate = %+v", exportedCerts[0])
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_pki_configs"] != 1 || counts["tenant_pki_certificates"] != 1 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetTenantPKIConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("Venafi config after purge err = %v, want ErrNoRows", err)
	}
	if list, err := pg.ListTenantPKICertificates(ctx, tenant, ""); err != nil || len(list) != 0 {
		t.Fatalf("Venafi certificates after purge = %+v err=%v", list, err)
	}
	if remaining, err := pg.GetTenantPKIConfig(ctx, other); err != nil || remaining.Role != "other" {
		t.Fatalf("other PKI config after purge = %+v err=%v", remaining, err)
	}
	if otherList, err := pg.ListTenantPKICertificates(ctx, other, "vault"); err != nil || len(otherList) != 1 ||
		otherList[0].SerialNumber != "OTHER1" {
		t.Fatalf("other PKI certificates after purge = %+v err=%v", otherList, err)
	}
	if deleted, err := pg.DeleteTenantPKIConfig(ctx, other); err != nil || !deleted {
		t.Fatalf("delete other PKI config = %v err=%v", deleted, err)
	}
}
