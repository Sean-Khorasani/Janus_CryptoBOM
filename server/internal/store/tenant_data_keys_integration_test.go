package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Live-DB check for schema 116 tenant envelope data keys: lazy create-or-get,
// rotation retiring the previous key while keeping it readable, tenant
// isolation, concurrent first-use safety, DSAR export redaction and purge.
func TestTenantDataKeysStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("tdk-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("tdk-other-%d", time.Now().UnixNano())
	race := fmt.Sprintf("tdk-race-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_data_keys WHERE tenant_id IN ($1,$2,$3)`, tenant, other, race)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2,$3)`, tenant, other, race)
	})
	for _, id := range []string{tenant, other, race} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}

	if _, err := pg.GetActiveTenantDataKey(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("initial active key err = %v, want ErrNoRows", err)
	}
	if keys, err := pg.ListTenantDataKeys(ctx, tenant); err != nil || len(keys) != 0 {
		t.Fatalf("initial key list = %+v err=%v", keys, err)
	}

	// Create-or-get is idempotent once an active key exists.
	first, err := pg.CreateOrGetTenantDataKey(ctx, tenant, "key-1", "wrapped-1", "admin-a")
	if err != nil || first.KeyID != "key-1" || first.Status != "active" || first.WrappedKey != "wrapped-1" || first.CreatedBy != "admin-a" {
		t.Fatalf("create first key = %+v err=%v", first, err)
	}
	again, err := pg.CreateOrGetTenantDataKey(ctx, tenant, "key-ignored", "wrapped-ignored", "admin-b")
	if err != nil || again.KeyID != "key-1" || again.WrappedKey != "wrapped-1" {
		t.Fatalf("create-or-get second call = %+v err=%v", again, err)
	}
	active, err := pg.GetActiveTenantDataKey(ctx, tenant)
	if err != nil || active.KeyID != "key-1" {
		t.Fatalf("active key = %+v err=%v", active, err)
	}
	// Tenant isolation.
	if _, err := pg.GetTenantDataKey(ctx, other, "key-1"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get key err = %v, want ErrNoRows", err)
	}
	if ifOther, err := pg.GetActiveTenantDataKey(ctx, other); !errors.Is(err, pgx.ErrNoRows) || ifOther != nil {
		t.Fatalf("other tenant active key = %+v err=%v", ifOther, err)
	}

	// Rotation retires the previous key but keeps it retrievable for decrypting
	// existing ciphertext.
	created, retired, err := pg.RotateTenantDataKey(ctx, tenant, "key-2", "wrapped-2", "admin-r")
	if err != nil || created.KeyID != "key-2" || created.Status != "active" || created.WrappedKey != "wrapped-2" {
		t.Fatalf("rotate created = %+v err=%v", created, err)
	}
	if retired == nil || retired.KeyID != "key-1" || retired.Status != "retired" || retired.RetiredAt == nil {
		t.Fatalf("rotate retired = %+v", retired)
	}
	oldKey, err := pg.GetTenantDataKey(ctx, tenant, "key-1")
	if err != nil || oldKey.Status != "retired" || oldKey.WrappedKey != "wrapped-1" || oldKey.RetiredAt == nil {
		t.Fatalf("retired key lookup = %+v err=%v", oldKey, err)
	}
	newActive, err := pg.GetActiveTenantDataKey(ctx, tenant)
	if err != nil || newActive.KeyID != "key-2" {
		t.Fatalf("active after rotate = %+v err=%v", newActive, err)
	}
	keys, err := pg.ListTenantDataKeys(ctx, tenant)
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys after rotate = %+v err=%v", keys, err)
	}
	statusByID := map[string]string{}
	for _, k := range keys {
		statusByID[k.KeyID] = k.Status
	}
	if statusByID["key-1"] != "retired" || statusByID["key-2"] != "active" {
		t.Fatalf("key statuses = %v", statusByID)
	}

	// Rotation with no prior active key (other tenant) retires nothing.
	otherKey, otherRetired, err := pg.RotateTenantDataKey(ctx, other, "other-1", "wrapped-other", "admin-o")
	if err != nil || otherKey.KeyID != "other-1" || otherRetired != nil {
		t.Fatalf("first rotate for other = %+v retired=%+v err=%v", otherKey, otherRetired, err)
	}

	// Concurrent first-use creation serializes via advisory lock: all callers
	// observe one key id and exactly one row exists.
	var wg sync.WaitGroup
	results := make([]string, 8)
	errs := make([]error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			k, err := pg.CreateOrGetTenantDataKey(ctx, race, fmt.Sprintf("race-key-%d", i), fmt.Sprintf("wrapped-%d", i), "racer")
			if err != nil {
				errs[i] = err
				return
			}
			results[i] = k.KeyID
		}(i)
	}
	wg.Wait()
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("concurrent create %d err = %v", i, errs[i])
		}
		if results[i] != results[0] {
			t.Fatalf("concurrent create returned different keys: %v", results)
		}
	}
	raceKeys, err := pg.ListTenantDataKeys(ctx, race)
	if err != nil || len(raceKeys) != 1 {
		t.Fatalf("race key rows = %+v err=%v", raceKeys, err)
	}

	// DSAR export includes key metadata but never wrapped_key material.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.TenantDataKeys, &exported); err != nil || len(exported) != 2 {
		t.Fatalf("exported tenant_data_keys = %s err=%v", string(exp.TenantDataKeys), err)
	}
	for _, row := range exported {
		if _, present := row["wrapped_key"]; present {
			t.Fatalf("DSAR export leaked wrapped_key: %+v", row)
		}
		if row["key_id"] == "" || row["status"] == "" {
			t.Fatalf("exported key metadata missing fields: %+v", row)
		}
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_data_keys"] != 2 {
		t.Fatalf("purge counts tenant_data_keys = %d err=%v", counts["tenant_data_keys"], err)
	}
	if _, err := pg.GetActiveTenantDataKey(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("active key after purge err = %v, want ErrNoRows", err)
	}
	// Other tenant keys untouched by purge.
	if _, err := pg.GetActiveTenantDataKey(ctx, other); err != nil {
		t.Fatalf("other tenant key affected by purge: %v", err)
	}
}
