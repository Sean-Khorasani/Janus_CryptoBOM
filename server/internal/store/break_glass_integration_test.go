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

// Live-DB check for schema 92 break-glass accounts, revocation, expiry state
// metadata, tenant isolation and DSAR export/purge.
func TestBreakGlassAccountsStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("bg-live-%d", suffix)
	other := fmt.Sprintf("bg-other-%d", suffix)
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	userA := fmt.Sprintf("breakglass-a-%d", suffix)
	userB := fmt.Sprintf("breakglass-b-%d", suffix)
	otherUser := fmt.Sprintf("breakglass-o-%d", suffix)
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM break_glass_accounts WHERE username IN ($1,$2,$3)`, userA, userB, otherUser)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM local_users WHERE username IN ($1,$2,$3)`, userA, userB, otherUser)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, u := range []struct{ name, tenant string }{{userA, tenant}, {userB, tenant}, {otherUser, other}} {
		if err := pg.UpsertLocalUser(ctx, &LocalUser{
			Username: u.name, PasswordHash: "hash-" + u.name, Role: "admin", TenantID: u.tenant, Status: "active",
		}); err != nil {
			t.Fatalf("create local user %s: %v", u.name, err)
		}
	}

	future := time.Now().UTC().Add(30 * time.Minute).Truncate(time.Second)
	account := &BreakGlassAccount{
		Username: userA, TenantID: tenant, Reason: "incident SEV-1 admin lockout",
		CreatedBy: "root", ExpiresAt: future,
	}
	if err := pg.CreateBreakGlassAccount(ctx, account); err != nil {
		t.Fatalf("create break-glass account: %v", err)
	}
	if account.CreatedAt.IsZero() {
		t.Fatal("created_at not set")
	}
	loaded, err := pg.GetBreakGlassAccount(ctx, userA)
	if err != nil || loaded.TenantID != tenant || loaded.Reason != "incident SEV-1 admin lockout" ||
		loaded.CreatedBy != "root" || !loaded.ExpiresAt.Equal(future) || loaded.RevokedAt != nil {
		t.Fatalf("get break-glass account = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetBreakGlassAccount(ctx, "missing-"+userA); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing break-glass err = %v, want ErrNoRows", err)
	}
	// Expired-but-unrevoked account is still returned; callers compute status.
	expired := &BreakGlassAccount{
		Username: userB, TenantID: tenant, Reason: "planned maintenance",
		CreatedBy: "root", ExpiresAt: time.Now().UTC().Add(-5 * time.Minute),
	}
	if err := pg.CreateBreakGlassAccount(ctx, expired); err != nil {
		t.Fatalf("create expired account: %v", err)
	}
	otherAccount := &BreakGlassAccount{
		Username: otherUser, TenantID: other, Reason: "other tenant",
		CreatedBy: "root-b", ExpiresAt: future,
	}
	if err := pg.CreateBreakGlassAccount(ctx, otherAccount); err != nil {
		t.Fatalf("create other account: %v", err)
	}
	list, err := pg.ListBreakGlassAccounts(ctx, tenant)
	if err != nil || len(list) != 2 {
		t.Fatalf("list tenant accounts = %+v err=%v", list, err)
	}
	for _, item := range list {
		if item.TenantID != tenant || item.Username == otherUser {
			t.Fatalf("tenant list leaked/mixed account: %+v", item)
		}
	}
	otherList, err := pg.ListBreakGlassAccounts(ctx, other)
	if err != nil || len(otherList) != 1 || otherList[0].Username != otherUser {
		t.Fatalf("other tenant list = %+v err=%v", otherList, err)
	}

	// Cross-tenant revoke does nothing; correct revoke marks revoked and disables user.
	now := time.Now().UTC().Truncate(time.Microsecond)
	if revoked, err := pg.RevokeBreakGlassAccount(ctx, other, userA, now); err != nil || revoked {
		t.Fatalf("cross-tenant revoke = %v err=%v", revoked, err)
	}
	if revoked, err := pg.RevokeBreakGlassAccount(ctx, tenant, userA, now); err != nil || !revoked {
		t.Fatalf("revoke = %v err=%v", revoked, err)
	}
	if revoked, err := pg.RevokeBreakGlassAccount(ctx, tenant, userA, now); err != nil || revoked {
		t.Fatalf("second revoke = %v err=%v", revoked, err)
	}
	revokedLoaded, err := pg.GetBreakGlassAccount(ctx, userA)
	if err != nil || revokedLoaded.RevokedAt == nil || !revokedLoaded.RevokedAt.Equal(now) {
		t.Fatalf("revoked account = %+v err=%v", revokedLoaded, err)
	}
	disabled, err := pg.GetLocalUser(ctx, userA)
	if err != nil || disabled.Status != "disabled" {
		t.Fatalf("local user after revoke = %+v err=%v", disabled, err)
	}
	stillActive, err := pg.GetLocalUser(ctx, userB)
	if err != nil || stillActive.Status != "active" {
		t.Fatalf("unrelated user status changed: %+v err=%v", stillActive, err)
	}

	// DSAR export includes records; purge cleans tenant rows without touching others.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.BreakGlassAccounts, &exported); err != nil || len(exported) != 2 {
		t.Fatalf("exported break-glass accounts = %s err=%v", string(exp.BreakGlassAccounts), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["break_glass_accounts"] != 2 || counts["local_users"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetBreakGlassAccount(ctx, userA); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("account after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.GetBreakGlassAccount(ctx, otherUser); err != nil || remaining.TenantID != other {
		t.Fatalf("other tenant account after purge = %+v err=%v", remaining, err)
	}
}
