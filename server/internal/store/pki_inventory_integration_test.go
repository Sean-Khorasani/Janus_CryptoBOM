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

// Live-DB check for schema 98 PKI certificate inventory storage, replacement,
// inventory sync metadata, tenant isolation and DSAR export/purge.
func TestPKIInventoryStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("pki-inv-live-%d", suffix)
	other := fmt.Sprintf("pki-inv-other-%d", suffix)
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
	for _, id := range []string{tenant, other} {
		if _, err := pg.UpsertTenantPKIConfig(ctx, &TenantPKIConfig{
			TenantID: id, Provider: "vault", BaseURL: "https://vault.example:8200",
			Mount: "pki_int", Role: "web-server", TokenCiphertext: "v1:token-" + id, UpdatedBy: "admin",
		}); err != nil {
			t.Fatalf("create pki config %s: %v", id, err)
		}
	}

	if list, err := pg.ListTenantPKICertificates(ctx, tenant, ""); err != nil || len(list) != 0 {
		t.Fatalf("initial inventory = %+v err=%v", list, err)
	}
	nb := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	na1 := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	na2 := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond)
	revoked := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	syncedAt := time.Now().UTC().Truncate(time.Microsecond)
	err := pg.ReplaceTenantPKICertificates(ctx, tenant, "vault", []TenantPKICertificate{
		{SerialNumber: "1a2b3c", CommonName: "edge.example", Subject: "CN=edge.example", Issuer: "CN=CA",
			NotBefore: &nb, NotAfter: &na1, CertificatePEM: "PEM-1"},
		{SerialNumber: "deadbeef", CommonName: "old.example", Subject: "CN=old.example", Issuer: "CN=CA",
			NotBefore: &nb, NotAfter: &na2, RevokedAt: &revoked, CertificatePEM: "PEM-2"},
	}, syncedAt)
	if err != nil {
		t.Fatalf("replace certificates: %v", err)
	}
	list, err := pg.ListTenantPKICertificates(ctx, tenant, "")
	if err != nil || len(list) != 2 || list[0].SerialNumber != "deadbeef" || list[1].SerialNumber != "1a2b3c" {
		t.Fatalf("listed inventory = %+v err=%v", list, err)
	}
	if list[0].RevokedAt == nil || !list[0].RevokedAt.Equal(revoked) || list[1].CertificatePEM != "PEM-1" ||
		list[1].NotAfter == nil || !list[1].NotAfter.Equal(na1) || !list[1].SyncedAt.Equal(syncedAt) {
		t.Fatalf("inventory row fields = %+v / %+v", list[0], list[1])
	}
	if otherList, err := pg.ListTenantPKICertificates(ctx, other, "vault"); err != nil || len(otherList) != 0 {
		t.Fatalf("other tenant inventory = %+v err=%v", otherList, err)
	}
	if err := pg.RecordTenantPKIInventorySync(ctx, tenant, "error", "vault returned HTTP 500", 0, syncedAt); err != nil {
		t.Fatalf("record inventory failure: %v", err)
	}
	cfg, err := pg.GetTenantPKIConfig(ctx, tenant)
	if err != nil || cfg.LastInventoryStatus != "error" || cfg.LastInventoryError != "vault returned HTTP 500" ||
		cfg.LastInventoryCount != 0 || cfg.LastInventorySyncedAt == nil {
		t.Fatalf("inventory config metadata = %+v err=%v", cfg, err)
	}
	if err := pg.RecordTenantPKIInventorySync(ctx, tenant, "synced", "", 2, syncedAt.Add(time.Second)); err != nil {
		t.Fatalf("record inventory success: %v", err)
	}

	// Replace with a smaller inventory removes stale serials.
	if err := pg.ReplaceTenantPKICertificates(ctx, tenant, "vault", []TenantPKICertificate{
		{SerialNumber: "1a2b3c", CommonName: "edge.example", NotAfter: &na1, CertificatePEM: "PEM-1"},
	}, syncedAt.Add(2*time.Second)); err != nil {
		t.Fatalf("replace smaller inventory: %v", err)
	}
	list, err = pg.ListTenantPKICertificates(ctx, tenant, "")
	if err != nil || len(list) != 1 || list[0].SerialNumber != "1a2b3c" {
		t.Fatalf("inventory after replace = %+v err=%v", list, err)
	}

	// DSAR export includes inventory rows; purge removes them without touching others.
	if err := pg.ReplaceTenantPKICertificates(ctx, other, "vault", []TenantPKICertificate{
		{SerialNumber: "other-1", CommonName: "other.example", CertificatePEM: "OTHER-PEM"},
	}, syncedAt); err != nil {
		t.Fatalf("other inventory: %v", err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.TenantPKICertificates, &exported); err != nil || len(exported) != 1 || exported[0]["serial_number"] != "1a2b3c" {
		t.Fatalf("exported pki certificates = %s err=%v", string(exp.TenantPKICertificates), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_pki_certificates"] != 1 || counts["tenant_pki_configs"] != 1 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if list, err := pg.ListTenantPKICertificates(ctx, tenant, ""); err != nil || len(list) != 0 {
		t.Fatalf("inventory after purge = %+v err=%v", list, err)
	}
	if _, err := pg.GetTenantPKIConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("config after purge err = %v, want ErrNoRows", err)
	}
	if otherList, err := pg.ListTenantPKICertificates(ctx, other, ""); err != nil || len(otherList) != 1 || otherList[0].SerialNumber != "other-1" {
		t.Fatalf("other inventory after purge = %+v err=%v", otherList, err)
	}
}
