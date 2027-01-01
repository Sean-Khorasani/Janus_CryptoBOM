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

// Live-DB check for schema 95 CMDB config storage, sync counters, tenant
// isolation and DSAR export/purge.
func TestCMDBConfigStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("cmdb-live-%d", suffix)
	other := fmt.Sprintf("cmdb-other-%d", suffix)
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_cmdb_configs WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})

	if _, err := pg.GetTenantCMDBConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing config err = %v, want ErrNoRows", err)
	}
	saved, err := pg.UpsertTenantCMDBConfig(ctx, &TenantCMDBConfig{
		TenantID: tenant, Provider: "servicenow", BaseURL: "https://instance.service-now.com",
		Resource: "cmdb_ci", Query: "install_status=1", Username: "svc-janus",
		PasswordCiphertext: "v1:cmdb-secret-1", FieldMapping: `{"hostname":"name"}`,
		UpdatedBy: "admin",
	})
	if err != nil || saved.Provider != "servicenow" || saved.Resource != "cmdb_ci" || saved.Query != "install_status=1" ||
		saved.Username != "svc-janus" || saved.PasswordCiphertext != "v1:cmdb-secret-1" ||
		saved.FieldMapping != `{"hostname":"name"}` || saved.UpdatedAt.IsZero() {
		t.Fatalf("upsert cmdb config = %+v err=%v", saved, err)
	}
	loaded, err := pg.GetTenantCMDBConfig(ctx, tenant)
	if err != nil || loaded.BaseURL != "https://instance.service-now.com" || loaded.PasswordCiphertext != "v1:cmdb-secret-1" {
		t.Fatalf("get cmdb config = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetTenantCMDBConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant cmdb config err = %v, want ErrNoRows", err)
	}

	synced := time.Now().UTC().Truncate(time.Microsecond)
	if err := pg.RecordTenantCMDBSync(ctx, tenant, "error", "upstream HTTP 500", 0, 0, 0, 0, synced); err != nil {
		t.Fatalf("record cmdb failure: %v", err)
	}
	if err := pg.RecordTenantCMDBSync(ctx, tenant, "synced", "", 12, 4, 3, 1, synced.Add(time.Second)); err != nil {
		t.Fatalf("record cmdb sync: %v", err)
	}
	saved, err = pg.UpsertTenantCMDBConfig(ctx, &TenantCMDBConfig{
		TenantID: tenant, Provider: "device42", BaseURL: "https://cmdb.example",
		Resource: "/api/1.0/devices/", Username: "svc2", PasswordCiphertext: "v1:cmdb-secret-2",
		FieldMapping: `{"hostname":"name"}`, UpdatedBy: "admin2",
	})
	if err != nil || saved.Provider != "device42" || saved.PasswordCiphertext != "v1:cmdb-secret-2" ||
		saved.LastSyncStatus != "synced" || saved.LastMatched != 12 || saved.LastUpdated != 4 ||
		saved.LastUnmatched != 3 || saved.LastSkipped != 1 || saved.LastSyncedAt == nil {
		t.Fatalf("updated cmdb config = %+v err=%v", saved, err)
	}

	if _, err := pg.UpsertTenantCMDBConfig(ctx, &TenantCMDBConfig{
		TenantID: other, Provider: "servicenow", BaseURL: "https://other.service-now.com",
		Resource: "cmdb_ci", Username: "svc", PasswordCiphertext: "v1:other-secret",
	}); err != nil {
		t.Fatalf("other cmdb config: %v", err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.TenantCMDBConfigs, &exported); err != nil || len(exported) != 1 {
		t.Fatalf("exported cmdb configs = %s err=%v", string(exp.TenantCMDBConfigs), err)
	}
	if _, leaked := exported[0]["password_ciphertext"]; leaked {
		t.Fatalf("export leaked cmdb password ciphertext: %+v", exported[0])
	}
	if exported[0]["provider"] != "device42" || exported[0]["resource"] != "/api/1.0/devices/" {
		t.Fatalf("exported cmdb config = %+v", exported[0])
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_cmdb_configs"] != 1 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetTenantCMDBConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cmdb config after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.GetTenantCMDBConfig(ctx, other); err != nil || remaining.Username != "svc" {
		t.Fatalf("other cmdb config after purge = %+v err=%v", remaining, err)
	}
	if deleted, err := pg.DeleteTenantCMDBConfig(ctx, other); err != nil || !deleted {
		t.Fatalf("delete cmdb config = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteTenantCMDBConfig(ctx, other); err != nil || deleted {
		t.Fatalf("second delete cmdb config = %v err=%v", deleted, err)
	}
}
