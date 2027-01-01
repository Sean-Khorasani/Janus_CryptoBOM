package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrLDAPLocalConflict indicates an LDAP username collides with a non-LDAP
// local account and must not be overwritten or logged in via LDAP.
var ErrLDAPLocalConflict = errors.New("LDAP username conflicts with a local account")

// TenantLDAPConfig is a tenant's LDAP/Active Directory connector configuration.
// BindPasswordCiphertext is encrypted at rest and never serialized.
type TenantLDAPConfig struct {
	TenantID               string            `json:"tenant_id"`
	Enabled                bool              `json:"enabled"`
	URL                    string            `json:"url"`
	StartTLS               bool              `json:"start_tls"`
	BindDN                 string            `json:"bind_dn"`
	BindPasswordCiphertext string            `json:"-"`
	BaseDN                 string            `json:"base_dn"`
	UserFilter             string            `json:"user_filter"`
	UsernameAttribute      string            `json:"username_attribute"`
	EmailAttribute         string            `json:"email_attribute"`
	DisplayNameAttribute   string            `json:"display_name_attribute"`
	GroupAttribute         string            `json:"group_attribute"`
	DefaultRole            string            `json:"default_role"`
	GroupRoleMappings      map[string]string `json:"group_role_mappings"`
	UpdatedBy              string            `json:"updated_by,omitempty"`
	UpdatedAt              time.Time         `json:"updated_at"`
	LastSyncAt             *time.Time        `json:"last_sync_at,omitempty"`
	LastSyncStatus         string            `json:"last_sync_status,omitempty"`
	LastSyncError          string            `json:"last_sync_error,omitempty"`
	LastSyncCreated        int               `json:"last_sync_created"`
	LastSyncUpdated        int               `json:"last_sync_updated"`
	LastSyncDisabled       int               `json:"last_sync_disabled"`
	LastSyncSkipped        int               `json:"last_sync_skipped"`
	LastSyncSeen           int               `json:"last_sync_seen"`
}

// LDAPUserProfile holds directory attributes for an LDAP-provisioned local user.
type LDAPUserProfile struct {
	Username    string    `json:"username"`
	TenantID    string    `json:"tenant_id,omitempty"`
	DirectoryDN string    `json:"directory_dn,omitempty"`
	Email       string    `json:"email,omitempty"`
	DisplayName string    `json:"display_name,omitempty"`
	Groups      []string  `json:"groups"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

const ldapConfigColumns = `tenant_id, enabled, url, start_tls, bind_dn, bind_password_ciphertext,
  base_dn, user_filter, username_attribute, email_attribute, display_name_attribute,
  group_attribute, default_role, group_role_mappings, updated_by, updated_at,
  last_sync_at, last_sync_status, last_sync_error, last_sync_created, last_sync_updated,
  last_sync_disabled, last_sync_skipped, last_sync_seen`

func scanLDAPConfig(row pgx.Row) (*TenantLDAPConfig, error) {
	var c TenantLDAPConfig
	var rawMappings []byte
	if err := row.Scan(&c.TenantID, &c.Enabled, &c.URL, &c.StartTLS, &c.BindDN, &c.BindPasswordCiphertext,
		&c.BaseDN, &c.UserFilter, &c.UsernameAttribute, &c.EmailAttribute, &c.DisplayNameAttribute,
		&c.GroupAttribute, &c.DefaultRole, &rawMappings, &c.UpdatedBy, &c.UpdatedAt,
		&c.LastSyncAt, &c.LastSyncStatus, &c.LastSyncError, &c.LastSyncCreated, &c.LastSyncUpdated,
		&c.LastSyncDisabled, &c.LastSyncSkipped, &c.LastSyncSeen); err != nil {
		return nil, err
	}
	c.GroupRoleMappings = map[string]string{}
	if len(rawMappings) > 0 {
		_ = json.Unmarshal(rawMappings, &c.GroupRoleMappings)
	}
	return &c, nil
}

// GetTenantLDAPConfig returns a tenant's LDAP config (pgx.ErrNoRows if absent).
func (p *Postgres) GetTenantLDAPConfig(ctx context.Context, tenantID string) (*TenantLDAPConfig, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+ldapConfigColumns+`
FROM tenant_ldap_configs WHERE tenant_id=$1`, tenantID)
	return scanLDAPConfig(row)
}

// UpsertTenantLDAPConfig creates or updates a tenant's LDAP config.
func (p *Postgres) UpsertTenantLDAPConfig(ctx context.Context, c *TenantLDAPConfig) (*TenantLDAPConfig, error) {
	if c == nil {
		return nil, errors.New("ldap config is required")
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	mappings := c.GroupRoleMappings
	if mappings == nil {
		mappings = map[string]string{}
	}
	rawMappings, err := json.Marshal(mappings)
	if err != nil {
		return nil, err
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO tenant_ldap_configs
(tenant_id, enabled, url, start_tls, bind_dn, bind_password_ciphertext, base_dn,
 user_filter, username_attribute, email_attribute, display_name_attribute,
 group_attribute, default_role, group_role_mappings, updated_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15)
ON CONFLICT (tenant_id) DO UPDATE SET
  enabled=EXCLUDED.enabled,
  url=EXCLUDED.url,
  start_tls=EXCLUDED.start_tls,
  bind_dn=EXCLUDED.bind_dn,
  bind_password_ciphertext=EXCLUDED.bind_password_ciphertext,
  base_dn=EXCLUDED.base_dn,
  user_filter=EXCLUDED.user_filter,
  username_attribute=EXCLUDED.username_attribute,
  email_attribute=EXCLUDED.email_attribute,
  display_name_attribute=EXCLUDED.display_name_attribute,
  group_attribute=EXCLUDED.group_attribute,
  default_role=EXCLUDED.default_role,
  group_role_mappings=EXCLUDED.group_role_mappings,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING `+ldapConfigColumns,
		c.TenantID, c.Enabled, c.URL, c.StartTLS, c.BindDN, c.BindPasswordCiphertext, c.BaseDN,
		c.UserFilter, c.UsernameAttribute, c.EmailAttribute, c.DisplayNameAttribute,
		c.GroupAttribute, c.DefaultRole, string(rawMappings), c.UpdatedBy)
	return scanLDAPConfig(row)
}

// DeleteTenantLDAPConfig removes a tenant's LDAP config.
func (p *Postgres) DeleteTenantLDAPConfig(ctx context.Context, tenantID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM tenant_ldap_configs WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RecordTenantLDAPSync records the outcome of a directory sync attempt.
func (p *Postgres) RecordTenantLDAPSync(ctx context.Context, tenantID, status, errMsg string, created, updated, disabled, skipped, seen int, syncedAt time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `UPDATE tenant_ldap_configs
SET last_sync_at=$2, last_sync_status=$3, last_sync_error=$4,
    last_sync_created=$5, last_sync_updated=$6, last_sync_disabled=$7,
    last_sync_skipped=$8, last_sync_seen=$9
WHERE tenant_id=$1`, tenantID, syncedAt, status, errMsg, created, updated, disabled, skipped, seen)
	return err
}

// UpsertLDAPUser provisions or updates a directory-managed local account and
// its LDAP profile. Existing non-LDAP local accounts are never overwritten.
func (p *Postgres) UpsertLDAPUser(ctx context.Context, tenantID string, profile *LDAPUserProfile, role string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if profile == nil || profile.Username == "" {
		return false, errors.New("username is required")
	}
	if role == "" {
		role = "viewer"
	}
	groups := profile.Groups
	if groups == nil {
		groups = []string{}
	}
	rawGroups, err := json.Marshal(groups)
	if err != nil {
		return false, err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var existingTenant string
	err = tx.QueryRow(ctx, `SELECT tenant_id FROM local_users WHERE username=$1 FOR UPDATE`, profile.Username).Scan(&existingTenant)
	created := false
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if _, err := tx.Exec(ctx, `INSERT INTO local_users (user_id, username, password_hash, role, tenant_id, status)
VALUES ($1,$2,'!ldap',$3,$4,'active')`, uuid.NewString(), profile.Username, role, tenantID); err != nil {
			return false, err
		}
		created = true
	case err != nil:
		return false, err
	default:
		if existingTenant != tenantID {
			return false, ErrLDAPLocalConflict
		}
		var profileTenant string
		if err := tx.QueryRow(ctx, `SELECT tenant_id FROM ldap_user_profiles WHERE username=$1`, profile.Username).Scan(&profileTenant); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return false, ErrLDAPLocalConflict
			}
			return false, err
		}
		if profileTenant != tenantID {
			return false, ErrLDAPLocalConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE local_users SET role=$2, updated_at=now() WHERE username=$1`, profile.Username, role); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ldap_user_profiles
(username, tenant_id, directory_dn, email, display_name, groups, updated_at)
VALUES ($1,$2,$3,$4,$5,$6::jsonb,now())
ON CONFLICT (username) DO UPDATE SET
  tenant_id=EXCLUDED.tenant_id,
  directory_dn=EXCLUDED.directory_dn,
  email=EXCLUDED.email,
  display_name=EXCLUDED.display_name,
  groups=EXCLUDED.groups,
  updated_at=now()`,
		profile.Username, tenantID, profile.DirectoryDN, profile.Email, profile.DisplayName, string(rawGroups)); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return created, nil
}

// DisableLDAPUsersNotIn disables active LDAP-managed users for a tenant whose
// usernames are not present in keep and returns the affected usernames.
func (p *Postgres) DisableLDAPUsersNotIn(ctx context.Context, tenantID string, keep []string) ([]string, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if keep == nil {
		keep = []string{}
	}
	rows, err := p.pool.Query(ctx, `UPDATE local_users u
SET status='disabled', updated_at=now()
WHERE u.tenant_id=$1 AND u.status <> 'disabled'
  AND EXISTS (SELECT 1 FROM ldap_user_profiles p WHERE p.username=u.username AND p.tenant_id=$1)
  AND NOT (u.username = ANY($2::text[]))
RETURNING u.username`, tenantID, keep)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	disabled := []string{}
	for rows.Next() {
		var username string
		if err := rows.Scan(&username); err != nil {
			return nil, err
		}
		disabled = append(disabled, username)
	}
	return disabled, rows.Err()
}
