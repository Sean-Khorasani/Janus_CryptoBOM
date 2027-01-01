package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Live-DB check for schema 111 idempotency_keys: reservation, replay,
// in-progress conflict, request fingerprint conflict, release on 5xx,
// expiry, tenant isolation and purge.
func TestIdempotencyKeysStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("idem-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("idem-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM idempotency_keys WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	now := time.Now().UTC()
	keyHash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	rec, state, err := pg.BeginIdempotencyKey(ctx, tenant, keyHash, "POST", "/api/cases", "req-hash-1", now, time.Hour)
	if err != nil || state != IdempotencyStarted || rec == nil || rec.Completed {
		t.Fatalf("first begin = %+v state=%s err=%v", rec, state, err)
	}
	// Concurrent identical request while in progress -> in_progress.
	_, state, err = pg.BeginIdempotencyKey(ctx, tenant, keyHash, "POST", "/api/cases", "req-hash-1", now, time.Hour)
	if err != nil || state != IdempotencyInProgress {
		t.Fatalf("in-flight begin state = %s err=%v, want in_progress", state, err)
	}
	// Different request fingerprint on same key -> conflict.
	recConflict, state, err := pg.BeginIdempotencyKey(ctx, tenant, keyHash, "POST", "/api/cases", "req-hash-2", now, time.Hour)
	if err != nil || state != IdempotencyConflict || recConflict == nil {
		t.Fatalf("fingerprint conflict state = %s err=%v", state, err)
	}
	// Different path or method on same key -> conflict.
	if _, state, err := pg.BeginIdempotencyKey(ctx, tenant, keyHash, "POST", "/api/policies", "req-hash-1", now, time.Hour); err != nil || state != IdempotencyConflict {
		t.Fatalf("path conflict state = %s err=%v", state, err)
	}
	// Release before completion frees the key for retry.
	if err := pg.ReleaseIdempotencyKey(ctx, tenant, keyHash); err != nil {
		t.Fatalf("release: %v", err)
	}
	rec, state, err = pg.BeginIdempotencyKey(ctx, tenant, keyHash, "POST", "/api/cases", "req-hash-1", now, time.Hour)
	if err != nil || state != IdempotencyStarted {
		t.Fatalf("begin after release = %+v state=%s err=%v", rec, state, err)
	}
	if err := pg.CompleteIdempotencyKey(ctx, tenant, keyHash, 201, []byte(`{"case_id":"abc"}`), "application/json"); err != nil {
		t.Fatalf("complete: %v", err)
	}
	// Release after completion must not delete completed records.
	if err := pg.ReleaseIdempotencyKey(ctx, tenant, keyHash); err != nil {
		t.Fatalf("release completed: %v", err)
	}
	replay, state, err := pg.BeginIdempotencyKey(ctx, tenant, keyHash, "POST", "/api/cases", "req-hash-1", now.Add(time.Minute), time.Hour)
	if err != nil || state != IdempotencyReplay || !replay.Completed || replay.StatusCode != 201 ||
		string(replay.ResponseBody) != `{"case_id":"abc"}` || replay.ContentType != "application/json" {
		t.Fatalf("replay = %+v state=%s err=%v", replay, state, err)
	}
	// Completed key with different fingerprint still conflicts.
	if _, state, err := pg.BeginIdempotencyKey(ctx, tenant, keyHash, "POST", "/api/cases", "other-body", now, time.Hour); err != nil || state != IdempotencyConflict {
		t.Fatalf("completed conflict state = %s err=%v", state, err)
	}

	// Tenant isolation: same key hash in another tenant is independent.
	otherRec, state, err := pg.BeginIdempotencyKey(ctx, other, keyHash, "POST", "/api/cases", "req-hash-1", now, time.Hour)
	if err != nil || state != IdempotencyStarted || otherRec.TenantID != other {
		t.Fatalf("other tenant begin = %+v state=%s err=%v", otherRec, state, err)
	}

	// Expiry: expired completed key is replaced with a fresh reservation.
	expKeyHash := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	_, state, err = pg.BeginIdempotencyKey(ctx, tenant, expKeyHash, "POST", "/api/cases", "exp1", now, 10*time.Second)
	if err != nil || state != IdempotencyStarted {
		t.Fatalf("exp key begin = %s err=%v", state, err)
	}
	if err := pg.CompleteIdempotencyKey(ctx, tenant, expKeyHash, 200, []byte(`{"ok":true}`), "application/json"); err != nil {
		t.Fatalf("complete exp key: %v", err)
	}
	expRec, state, err := pg.BeginIdempotencyKey(ctx, tenant, expKeyHash, "POST", "/api/cases", "exp1", now.Add(11*time.Second), time.Hour)
	if err != nil || state != IdempotencyStarted || expRec.Completed {
		t.Fatalf("expired begin = %+v state=%s err=%v", expRec, state, err)
	}
	if err := pg.CompleteIdempotencyKey(ctx, tenant, expKeyHash, 202, nil, ""); err != nil {
		t.Fatalf("complete with empty body: %v", err)
	}
	emptyReplay, state, err := pg.BeginIdempotencyKey(ctx, tenant, expKeyHash, "POST", "/api/cases", "exp1", now.Add(20*time.Second), time.Hour)
	if err != nil || state != IdempotencyReplay || emptyReplay.StatusCode != 202 || emptyReplay.ContentType != "application/json" || len(emptyReplay.ResponseBody) != 0 {
		t.Fatalf("empty body replay = %+v state=%s err=%v", emptyReplay, state, err)
	}

	// Tenant purge deletes idempotency rows for the purged tenant.
	purgeTenant := fmt.Sprintf("idem-purge-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id=$1`, purgeTenant) })
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: purgeTenant, Name: purgeTenant}); err != nil {
		t.Fatalf("create purge tenant: %v", err)
	}
	if _, _, err := pg.BeginIdempotencyKey(ctx, purgeTenant, expKeyHash, "POST", "/api/cases", "h", now, time.Hour); err != nil {
		t.Fatalf("begin purge tenant key: %v", err)
	}
	counts, err := pg.PurgeTenantData(ctx, purgeTenant)
	if err != nil || counts["idempotency_keys"] != 1 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	var remaining int
	if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM idempotency_keys WHERE tenant_id=$1`, purgeTenant).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("idempotency rows after purge = %d err=%v", remaining, err)
	}
}
