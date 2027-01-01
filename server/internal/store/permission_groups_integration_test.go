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

// Live-DB check for schema 91 permission groups, user assignment, uniqueness,
// tenant isolation, delete guards and DSAR export/purge.
func TestPermissionGroupsStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("pg-live-%d", suffix)
	other := fmt.Sprintf("pg-other-%d", suffix)
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	userA := fmt.Sprintf("alice-%d", suffix)
	userB := fmt.Sprintf("bob-%d", suffix)
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM api_tokens WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM local_users WHERE username IN ($1,$2)`, userA, userB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM permission_groups WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})

	group, err := pg.CreatePermissionGroup(ctx, &PermissionGroup{
		TenantID: tenant, Name: "SOC Analyst", Description: "Triage only",
		Permissions: []string{"cases:write", "cases:read"}, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if group.GroupID == "" || group.Name != "SOC Analyst" || len(group.Permissions) != 2 {
		t.Fatalf("created group = %+v", group)
	}
	if _, err := pg.CreatePermissionGroup(ctx, &PermissionGroup{TenantID: tenant, Name: "SOC Analyst", Permissions: []string{}}); err == nil {
		t.Fatal("duplicate group name in same tenant should fail")
	}
	otherGroup, err := pg.CreatePermissionGroup(ctx, &PermissionGroup{TenantID: other, Name: "SOC Analyst", Permissions: []string{"findings:read"}})
	if err != nil {
		t.Fatalf("same name in other tenant should succeed: %v", err)
	}
	if _, err := pg.GetPermissionGroup(ctx, tenant, otherGroup.GroupID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err = %v, want ErrNoRows", err)
	}
	groups, err := pg.ListPermissionGroups(ctx, tenant)
	if err != nil || len(groups) != 1 || groups[0].GroupID != group.GroupID {
		t.Fatalf("list groups = %+v err=%v", groups, err)
	}

	// Assign to a local user and ensure reads expose the pointer.
	if err := pg.UpsertLocalUser(ctx, &LocalUser{
		Username: userA, PasswordHash: "hash-a", Role: "operator", TenantID: tenant, Status: "active",
		PermissionGroupID: &group.GroupID,
	}); err != nil {
		t.Fatalf("create user with group: %v", err)
	}
	if err := pg.UpsertLocalUser(ctx, &LocalUser{
		Username: userB, PasswordHash: "hash-b", Role: "viewer", TenantID: tenant, Status: "active",
	}); err != nil {
		t.Fatalf("create user without group: %v", err)
	}
	loaded, err := pg.GetLocalUser(ctx, userA)
	if err != nil || loaded.PermissionGroupID == nil || *loaded.PermissionGroupID != group.GroupID {
		t.Fatalf("get user A group = %+v err=%v", loaded, err)
	}
	listed, err := pg.ListLocalUsers(ctx, tenant)
	if err != nil || len(listed) != 2 {
		t.Fatalf("list users = %+v err=%v", listed, err)
	}
	foundA, foundB := false, false
	for _, u := range listed {
		if u.Username == userA && u.PermissionGroupID != nil && *u.PermissionGroupID == group.GroupID {
			foundA = true
		}
		if u.Username == userB && u.PermissionGroupID == nil {
			foundB = true
		}
	}
	if !foundA || !foundB {
		t.Fatalf("listed users group pointers: A=%t B=%t users=%+v", foundA, foundB, listed)
	}
	if n, err := pg.CountLocalUsersWithPermissionGroup(ctx, tenant, group.GroupID); err != nil || n != 1 {
		t.Fatalf("count users in group = %d err=%v", n, err)
	}
	if n, err := pg.CountLocalUsersWithPermissionGroup(ctx, other, group.GroupID); err != nil || n != 0 {
		t.Fatalf("cross-tenant count users in group = %d err=%v", n, err)
	}
	assigned, err := pg.ListLocalUsersByPermissionGroup(ctx, tenant, group.GroupID)
	if err != nil || len(assigned) != 1 || assigned[0].Username != userA {
		t.Fatalf("list users by group = %+v err=%v", assigned, err)
	}

	// Update permissions/description.
	updated, err := pg.UpdatePermissionGroup(ctx, &PermissionGroup{
		GroupID: group.GroupID, TenantID: tenant, Name: "SOC Analyst 2", Description: "Expanded",
		Permissions: []string{"cases:read", "cases:write", "findings:read"},
	})
	if err != nil || updated.Name != "SOC Analyst 2" || len(updated.Permissions) != 3 || updated.Description != "Expanded" {
		t.Fatalf("update group = %+v err=%v", updated, err)
	}
	if _, err := pg.UpdatePermissionGroup(ctx, &PermissionGroup{
		GroupID: group.GroupID, TenantID: other, Name: "hijack", Permissions: []string{},
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant update err = %v, want ErrNoRows", err)
	}

	// API tokens can be bound to a group; reads/rotate preserve the binding and
	// active tokens block group deletion until revoked.
	tokenHash := fmt.Sprintf("tok-hash-%d", suffix)
	if err := pg.CreateAPIToken(ctx, &APIToken{
		TokenID: fmt.Sprintf("tok-%d", suffix), Name: "scoped-ci", Prefix: "jn_scoped1234", TokenHash: tokenHash,
		Role: "viewer", TenantID: tenant, PermissionGroupID: &group.GroupID, CreatedBy: "admin",
	}); err != nil {
		t.Fatalf("create scoped api token: %v", err)
	}
	tok, err := pg.GetAPITokenByHash(ctx, tokenHash)
	if err != nil || tok.PermissionGroupID == nil || *tok.PermissionGroupID != group.GroupID || tok.Role != "viewer" {
		t.Fatalf("get scoped api token = %+v err=%v", tok, err)
	}
	rotated, err := pg.RotateAPIToken(ctx, tok.TokenID, tenant, tokenHash+"-rot", "jn_rotated123")
	if err != nil || rotated.PermissionGroupID == nil || *rotated.PermissionGroupID != group.GroupID {
		t.Fatalf("rotate scoped api token = %+v err=%v", rotated, err)
	}
	if n, err := pg.CountAPITokensWithPermissionGroup(ctx, tenant, group.GroupID); err != nil || n != 1 {
		t.Fatalf("count api tokens in group = %d err=%v", n, err)
	}
	tokenList, err := pg.ListAPITokens(ctx, tenant)
	if err != nil || len(tokenList) != 1 || tokenList[0].PermissionGroupID == nil || *tokenList[0].PermissionGroupID != group.GroupID {
		t.Fatalf("list api tokens = %+v err=%v", tokenList, err)
	}

	// Assigned groups cannot be deleted.
	if deleted, err := pg.DeletePermissionGroup(ctx, tenant, group.GroupID); err != nil || deleted {
		t.Fatalf("delete assigned group = %v err=%v", deleted, err)
	}
	if ok, err := pg.RevokeAPIToken(ctx, tok.TokenID, tenant); err != nil || !ok {
		t.Fatalf("revoke scoped api token = %v err=%v", ok, err)
	}
	if n, err := pg.CountAPITokensWithPermissionGroup(ctx, tenant, group.GroupID); err != nil || n != 0 {
		t.Fatalf("count api tokens after revoke = %d err=%v", n, err)
	}
	// DSAR export includes permission_groups and user assignment, purge cleans up.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exportedGroups []map[string]any
	if err := json.Unmarshal(exp.PermissionGroups, &exportedGroups); err != nil || len(exportedGroups) != 1 {
		t.Fatalf("exported groups = %s err=%v", string(exp.PermissionGroups), err)
	}
	if exportedGroups[0]["name"] != "SOC Analyst 2" {
		t.Fatalf("exported group = %+v", exportedGroups[0])
	}
	var exportedTokens []map[string]any
	if err := json.Unmarshal(exp.APITokens, &exportedTokens); err != nil || len(exportedTokens) != 1 ||
		exportedTokens[0]["permission_group_id"] != group.GroupID {
		t.Fatalf("exported api tokens = %s err=%v", string(exp.APITokens), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["permission_groups"] != 1 || counts["local_users"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetPermissionGroup(ctx, tenant, group.GroupID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("group after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.GetPermissionGroup(ctx, other, otherGroup.GroupID); err != nil || remaining.Name != "SOC Analyst" {
		t.Fatalf("other tenant group after purge = %+v err=%v", remaining, err)
	}

	// Unassigned delete path on a fresh group.
	unassigned, err := pg.CreatePermissionGroup(ctx, &PermissionGroup{TenantID: other, Name: "Delete Me", Permissions: []string{"reports:read"}})
	if err != nil {
		t.Fatalf("create unassigned group: %v", err)
	}
	if deleted, err := pg.DeletePermissionGroup(ctx, other, unassigned.GroupID); err != nil || !deleted {
		t.Fatalf("delete unassigned group = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeletePermissionGroup(ctx, other, unassigned.GroupID); err != nil || deleted {
		t.Fatalf("second delete group = %v err=%v", deleted, err)
	}
}
