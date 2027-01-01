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

// Live-DB check for schema 106 LDAP config storage, LDAP-provisioned local
// users/profiles, deprovisioning, tenant isolation and DSAR export/purge.
func TestLDAPConfigAndUserStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("ldap-live-%d", suffix)
	other := fmt.Sprintf("ldap-other-%d", suffix)
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM ldap_user_profiles WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM local_users WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_ldap_configs WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	if _, err := pg.GetTenantLDAPConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing LDAP config err = %v, want ErrNoRows", err)
	}
	saved, err := pg.UpsertTenantLDAPConfig(ctx, &TenantLDAPConfig{
		TenantID: tenant, Enabled: true, URL: "ldaps://ldap.example.com",
		BindDN: "cn=svc,dc=example,dc=com", BindPasswordCiphertext: "v1:ldap-bind-secret",
		BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})",
		UsernameAttribute: "uid", EmailAttribute: "mail", DisplayNameAttribute: "cn",
		GroupAttribute: "memberOf", DefaultRole: "viewer",
		GroupRoleMappings: map[string]string{"CN=SOC Admins,DC=example,DC=com": "admin", "Platform": "operator"},
		UpdatedBy:         "admin",
	})
	if err != nil || !saved.Enabled || saved.URL != "ldaps://ldap.example.com" || saved.BindDN != "cn=svc,dc=example,dc=com" ||
		saved.BindPasswordCiphertext != "v1:ldap-bind-secret" || saved.BaseDN != "dc=example,dc=com" ||
		saved.UserFilter != "(uid={username})" || saved.GroupRoleMappings["Platform"] != "operator" ||
		saved.UpdatedAt.IsZero() {
		t.Fatalf("upsert LDAP config = %+v err=%v", saved, err)
	}
	loaded, err := pg.GetTenantLDAPConfig(ctx, tenant)
	if err != nil || loaded.BindPasswordCiphertext != "v1:ldap-bind-secret" || len(loaded.GroupRoleMappings) != 2 {
		t.Fatalf("get LDAP config = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetTenantLDAPConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant LDAP config err = %v, want ErrNoRows", err)
	}

	syncedAt := time.Now().UTC().Truncate(time.Microsecond)
	if err := pg.RecordTenantLDAPSync(ctx, tenant, "error", "ldap list failed", 0, 0, 0, 0, 0, syncedAt); err != nil {
		t.Fatalf("record LDAP sync failure: %v", err)
	}
	if err := pg.RecordTenantLDAPSync(ctx, tenant, "synced", "", 2, 1, 3, 4, 9, syncedAt.Add(time.Second)); err != nil {
		t.Fatalf("record LDAP sync success: %v", err)
	}
	saved, err = pg.UpsertTenantLDAPConfig(ctx, &TenantLDAPConfig{
		TenantID: tenant, Enabled: true, URL: "ldap://127.0.0.1:389",
		BindDN: "cn=svc,dc=example,dc=com", BindPasswordCiphertext: "v1:ldap-bind-secret-2",
		BaseDN: "dc=example,dc=com", UserFilter: "(|(uid={username})(sAMAccountName={username}))",
		DefaultRole: "operator",
	})
	if err != nil || saved.URL != "ldap://127.0.0.1:389" || saved.DefaultRole != "operator" ||
		saved.LastSyncStatus != "synced" || saved.LastSyncCreated != 2 || saved.LastSyncUpdated != 1 ||
		saved.LastSyncDisabled != 3 || saved.LastSyncSkipped != 4 || saved.LastSyncSeen != 9 ||
		saved.LastSyncAt == nil || !saved.LastSyncAt.Equal(syncedAt.Add(time.Second)) {
		t.Fatalf("updated LDAP config = %+v err=%v", saved, err)
	}

	// LDAP user provisioning/update/conflict handling.
	groups := []string{"CN=SOC Admins,DC=example,DC=com", "Platform"}
	created, err := pg.UpsertLDAPUser(ctx, tenant, &LDAPUserProfile{
		Username: "alice", TenantID: tenant, DirectoryDN: "CN=Alice,DC=example,DC=com",
		Email: "alice@example.com", DisplayName: "Alice Smith", Groups: groups,
	}, "admin")
	if err != nil || !created {
		t.Fatalf("create LDAP user alice = created=%v err=%v", created, err)
	}
	alice, err := pg.GetLocalUser(ctx, "alice")
	if err != nil || alice.TenantID != tenant || alice.Role != "admin" || alice.PasswordHash != "!ldap" || alice.Status != "active" {
		t.Fatalf("created alice = %+v err=%v", alice, err)
	}
	created, err = pg.UpsertLDAPUser(ctx, tenant, &LDAPUserProfile{
		Username: "alice", TenantID: tenant, DirectoryDN: "CN=Alice,DC=example,DC=com",
		Email: "alice-new@example.com", DisplayName: "Alice Smith", Groups: []string{},
	}, "viewer")
	if err != nil || created {
		t.Fatalf("update LDAP user alice = created=%v err=%v", created, err)
	}
	alice, err = pg.GetLocalUser(ctx, "alice")
	if err != nil || alice.Role != "viewer" || alice.Status != "active" {
		t.Fatalf("updated alice = %+v err=%v", alice, err)
	}
	// Disabling a user is preserved by a subsequent directory update.
	if _, err := pg.pool.Exec(ctx, `UPDATE local_users SET status='disabled' WHERE username='alice'`); err != nil {
		t.Fatalf("disable alice: %v", err)
	}
	if _, err := pg.UpsertLDAPUser(ctx, tenant, &LDAPUserProfile{
		Username: "alice", TenantID: tenant, DirectoryDN: "CN=Alice,DC=example,DC=com",
	}, "operator"); err != nil {
		t.Fatalf("update disabled alice: %v", err)
	}
	alice, _ = pg.GetLocalUser(ctx, "alice")
	if alice.Role != "operator" || alice.Status != "disabled" {
		t.Fatalf("alice after disabled update = %+v", alice)
	}
	// Local accounts are never overwritten by LDAP provisioning.
	if err := pg.UpsertLocalUser(ctx, &LocalUser{
		Username: "local1", PasswordHash: "local-hash", Role: "viewer", TenantID: tenant, Status: "active",
	}); err != nil {
		t.Fatalf("create local1: %v", err)
	}
	if _, err := pg.UpsertLDAPUser(ctx, tenant, &LDAPUserProfile{
		Username: "local1", TenantID: tenant, DirectoryDN: "CN=Local1,DC=example,DC=com",
	}, "admin"); !errors.Is(err, ErrLDAPLocalConflict) {
		t.Fatalf("local conflict err = %v, want ErrLDAPLocalConflict", err)
	}
	local1, _ := pg.GetLocalUser(ctx, "local1")
	if local1.PasswordHash != "local-hash" || local1.Role != "viewer" {
		t.Fatalf("local1 overwritten by LDAP: %+v", local1)
	}
	for _, username := range []string{"bob", "carol"} {
		if created, err := pg.UpsertLDAPUser(ctx, tenant, &LDAPUserProfile{
			Username: username, TenantID: tenant, DirectoryDN: "CN=" + username + ",DC=example,DC=com",
			Email: username + "@example.com",
		}, "viewer"); err != nil || !created {
			t.Fatalf("create LDAP user %s = %v err=%v", username, created, err)
		}
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE local_users SET status='active' WHERE username='alice'`); err != nil {
		t.Fatalf("reactivate alice: %v", err)
	}
	disabled, err := pg.DisableLDAPUsersNotIn(ctx, tenant, []string{"alice", "carol", "local1"})
	if err != nil || len(disabled) != 1 || disabled[0] != "bob" {
		t.Fatalf("disable missing LDAP users = %+v err=%v", disabled, err)
	}
	bob, _ := pg.GetLocalUser(ctx, "bob")
	carol, _ := pg.GetLocalUser(ctx, "carol")
	local1, _ = pg.GetLocalUser(ctx, "local1")
	if bob.Status != "disabled" || carol.Status != "active" || local1.Status != "active" {
		t.Fatalf("statuses after deprovision bob=%s carol=%s local=%s", bob.Status, carol.Status, local1.Status)
	}
	disabled, err = pg.DisableLDAPUsersNotIn(ctx, tenant, []string{"alice", "bob", "carol", "local1"})
	if err != nil || len(disabled) != 0 {
		t.Fatalf("second disable = %+v err=%v", disabled, err)
	}

	if _, err := pg.UpsertTenantLDAPConfig(ctx, &TenantLDAPConfig{
		TenantID: other, Enabled: true, URL: "ldaps://ldap-other.example.com",
		BaseDN: "dc=other", BindPasswordCiphertext: "v1:other-ldap-secret",
	}); err != nil {
		t.Fatalf("other tenant LDAP config: %v", err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exportedConfigs []map[string]any
	if err := json.Unmarshal(exp.TenantLDAPConfigs, &exportedConfigs); err != nil || len(exportedConfigs) != 1 {
		t.Fatalf("exported LDAP configs = %s err=%v", string(exp.TenantLDAPConfigs), err)
	}
	if _, leaked := exportedConfigs[0]["bind_password_ciphertext"]; leaked {
		t.Fatalf("export leaked LDAP bind password ciphertext: %+v", exportedConfigs[0])
	}
	if exportedConfigs[0]["url"] != "ldap://127.0.0.1:389" || exportedConfigs[0]["enabled"] != true {
		t.Fatalf("exported LDAP config = %+v", exportedConfigs[0])
	}
	var exportedProfiles []map[string]any
	if err := json.Unmarshal(exp.LDAPUserProfiles, &exportedProfiles); err != nil || len(exportedProfiles) != 3 {
		t.Fatalf("exported LDAP profiles = %s err=%v", string(exp.LDAPUserProfiles), err)
	}
	if exportedProfiles[0]["username"] != "alice" || exportedProfiles[0]["directory_dn"] != "CN=Alice,DC=example,DC=com" {
		t.Fatalf("exported LDAP profiles = %+v", exportedProfiles)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_ldap_configs"] != 1 || counts["ldap_user_profiles"] != 3 || counts["local_users"] != 4 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetTenantLDAPConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("LDAP config after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.GetTenantLDAPConfig(ctx, other); err != nil || remaining.URL != "ldaps://ldap-other.example.com" {
		t.Fatalf("other LDAP config after purge = %+v err=%v", remaining, err)
	}
	if deleted, err := pg.DeleteTenantLDAPConfig(ctx, other); err != nil || !deleted {
		t.Fatalf("delete other LDAP config = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteTenantLDAPConfig(ctx, other); err != nil || deleted {
		t.Fatalf("second delete other LDAP config = %v err=%v", deleted, err)
	}
}
