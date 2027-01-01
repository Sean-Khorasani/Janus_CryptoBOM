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

// Live-DB check for schema 88 tenant memberships, tenant isolation, DSAR and user cascade.
func TestTenantMembershipsStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenantA := fmt.Sprintf("member-a-%d", time.Now().UnixNano())
	tenantB := fmt.Sprintf("member-b-%d", time.Now().UnixNano())
	username := fmt.Sprintf("multi-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM local_users WHERE username=$1`, username)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_memberships WHERE tenant_id IN ($1,$2) OR username=$3`, tenantA, tenantB, username)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
	})
	for _, id := range []string{tenantA, tenantB} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	user := &LocalUser{Username: username, PasswordHash: "hash", Role: "viewer", TenantID: tenantA, Status: "active"}
	if err := pg.UpsertLocalUser(ctx, user); err != nil {
		t.Fatalf("create local user: %v", err)
	}
	m, err := pg.UpsertTenantMembership(ctx, &TenantMembership{
		Username: username, TenantID: tenantB, Role: "operator",
	}, "admin-a")
	if err != nil || m.Role != "operator" || m.CreatedBy != "admin-a" {
		t.Fatalf("upsert membership = %+v err=%v", m, err)
	}
	updated, err := pg.UpsertTenantMembership(ctx, &TenantMembership{
		Username: username, TenantID: tenantB, Role: "admin",
	}, "admin-b")
	if err != nil || updated.Role != "admin" || updated.CreatedBy != "admin-a" {
		t.Fatalf("update membership = %+v err=%v", updated, err)
	}
	listTenant, err := pg.ListTenantMembershipsForTenant(ctx, tenantB)
	if err != nil || len(listTenant) != 1 || listTenant[0].Username != username || listTenant[0].Role != "admin" {
		t.Fatalf("tenant memberships = %+v err=%v", listTenant, err)
	}
	otherTenantList, err := pg.ListTenantMembershipsForTenant(ctx, tenantA)
	if err != nil || len(otherTenantList) != 0 {
		t.Fatalf("primary tenant should have no extra memberships: %+v err=%v", otherTenantList, err)
	}
	listUser, err := pg.ListTenantMembershipsForUser(ctx, username)
	if err != nil || len(listUser) != 1 || listUser[0].TenantID != tenantB {
		t.Fatalf("user memberships = %+v err=%v", listUser, err)
	}
	got, err := pg.GetTenantMembership(ctx, username, tenantB)
	if err != nil || got.Role != "admin" {
		t.Fatalf("get membership = %+v err=%v", got, err)
	}
	if _, err := pg.GetTenantMembership(ctx, username, "missing-tenant"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing membership err = %v", err)
	}

	exp, err := pg.ExportTenantData(ctx, tenantA)
	if err != nil {
		t.Fatalf("export tenantA: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.TenantMemberships, &rows); err != nil || len(rows) != 1 || rows[0]["tenant_id"] != tenantB {
		t.Fatalf("exported memberships = %s err=%v", string(exp.TenantMemberships), err)
	}
	if deleted, err := pg.DeleteTenantMembership(ctx, tenantB, username); err != nil || !deleted {
		t.Fatalf("delete membership = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteTenantMembership(ctx, tenantB, username); err != nil || deleted {
		t.Fatalf("second delete membership = %v err=%v", deleted, err)
	}

	// Recreate membership then purge the primary tenant: membership must be removed in DSAR purge.
	if _, err := pg.UpsertTenantMembership(ctx, &TenantMembership{
		Username: username, TenantID: tenantB, Role: "viewer",
	}, "admin-a"); err != nil {
		t.Fatalf("recreate membership: %v", err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenantA)
	if err != nil {
		t.Fatalf("purge tenantA: %v", err)
	}
	if counts["tenant_memberships"] != 1 || counts["local_users"] != 1 {
		t.Fatalf("purge counts = %+v", counts)
	}
	if _, err := pg.GetTenantMembership(ctx, username, tenantB); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("membership survived purge: %v", err)
	}

	// Cascade delete when local user is deleted.
	user2 := &LocalUser{Username: username + "-2", PasswordHash: "hash", Role: "viewer", TenantID: tenantB, Status: "active"}
	if err := pg.UpsertLocalUser(ctx, user2); err != nil {
		t.Fatalf("create user2: %v", err)
	}
	t.Cleanup(func() { _, _ = pg.pool.Exec(ctx, `DELETE FROM local_users WHERE username=$1`, username+"-2") })
	if _, err := pg.UpsertTenantMembership(ctx, &TenantMembership{
		Username: user2.Username, TenantID: tenantA, Role: "operator",
	}, "admin"); err != nil {
		t.Fatalf("membership user2: %v", err)
	}
	if err := pg.DeleteLocalUser(ctx, user2.Username); err != nil {
		t.Fatalf("delete user2: %v", err)
	}
	if _, err := pg.GetTenantMembership(ctx, user2.Username, tenantA); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("membership survived user cascade: %v", err)
	}
}
