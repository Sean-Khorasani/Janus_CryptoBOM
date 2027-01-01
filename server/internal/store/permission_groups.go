package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const permissionGroupColumns = `group_id::text, tenant_id, name, description, permissions, COALESCE(department_id::text,''), created_by, created_at, updated_at`

func scanPermissionGroup(row pgx.Row) (*PermissionGroup, error) {
	var g PermissionGroup
	if err := row.Scan(&g.GroupID, &g.TenantID, &g.Name, &g.Description, &g.Permissions, &g.DepartmentID, &g.CreatedBy, &g.CreatedAt, &g.UpdatedAt); err != nil {
		return nil, err
	}
	if g.Permissions == nil {
		g.Permissions = []string{}
	}
	return &g, nil
}

// ListPermissionGroups returns a tenant's permission groups ordered by name.
func (p *Postgres) ListPermissionGroups(ctx context.Context, tenantID string) ([]PermissionGroup, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+permissionGroupColumns+`
FROM permission_groups WHERE tenant_id=$1 ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PermissionGroup{}
	for rows.Next() {
		g, err := scanPermissionGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *g)
	}
	return out, rows.Err()
}

// GetPermissionGroup returns a tenant-scoped permission group by id.
func (p *Postgres) GetPermissionGroup(ctx context.Context, tenantID, groupID string) (*PermissionGroup, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+permissionGroupColumns+`
FROM permission_groups WHERE tenant_id=$1 AND group_id::text=$2`, tenantID, groupID)
	return scanPermissionGroup(row)
}

// CreatePermissionGroup inserts a tenant permission group.
func (p *Postgres) CreatePermissionGroup(ctx context.Context, g *PermissionGroup) (*PermissionGroup, error) {
	if g == nil || g.Name == "" {
		return nil, errors.New("name is required")
	}
	if g.GroupID == "" {
		g.GroupID = uuid.NewString()
	}
	if g.TenantID == "" {
		g.TenantID = "default"
	}
	if g.Permissions == nil {
		g.Permissions = []string{}
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO permission_groups
(group_id, tenant_id, name, description, permissions, department_id, created_by)
VALUES ($1::uuid,$2,$3,$4,$5,NULLIF($6,'')::uuid,$7)
RETURNING `+permissionGroupColumns,
		g.GroupID, g.TenantID, g.Name, g.Description, g.Permissions, g.DepartmentID, g.CreatedBy)
	return scanPermissionGroup(row)
}

// UpdatePermissionGroup updates name, description and permissions in place.
func (p *Postgres) UpdatePermissionGroup(ctx context.Context, g *PermissionGroup) (*PermissionGroup, error) {
	if g == nil {
		return nil, errors.New("permission group is required")
	}
	if g.TenantID == "" {
		g.TenantID = "default"
	}
	if g.Permissions == nil {
		g.Permissions = []string{}
	}
	row := p.pool.QueryRow(ctx, `UPDATE permission_groups
SET name=$3, description=$4, permissions=$5, department_id=NULLIF($6,'')::uuid, updated_at=now()
WHERE tenant_id=$1 AND group_id::text=$2
RETURNING `+permissionGroupColumns,
		g.TenantID, g.GroupID, g.Name, g.Description, g.Permissions, g.DepartmentID)
	return scanPermissionGroup(row)
}

// DeletePermissionGroup removes an unassigned tenant permission group.
func (p *Postgres) DeletePermissionGroup(ctx context.Context, tenantID, groupID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM permission_groups
WHERE tenant_id=$1 AND group_id::text=$2
  AND NOT EXISTS (SELECT 1 FROM local_users WHERE permission_group_id=permission_groups.group_id)
  AND NOT EXISTS (SELECT 1 FROM api_tokens WHERE permission_group_id=permission_groups.group_id AND revoked_at IS NULL)`,
		tenantID, groupID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// CountPermissionGroupsForDepartment counts tenant permission groups scoped to
// a department.
func (p *Postgres) CountPermissionGroupsForDepartment(ctx context.Context, tenantID, departmentID string) (int, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var n int
	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM permission_groups
WHERE tenant_id=$1 AND department_id::text=$2`, tenantID, departmentID).Scan(&n)
	return n, err
}

// CountLocalUsersWithPermissionGroup counts users assigned to a tenant group.
func (p *Postgres) CountLocalUsersWithPermissionGroup(ctx context.Context, tenantID, groupID string) (int, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var n int
	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM local_users
WHERE tenant_id=$1 AND permission_group_id::text=$2`, tenantID, groupID).Scan(&n)
	return n, err
}

// ListLocalUsersByPermissionGroup returns users assigned to a tenant group.
func (p *Postgres) ListLocalUsersByPermissionGroup(ctx context.Context, tenantID, groupID string) ([]LocalUser, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT user_id, username, password_hash, role, tenant_id, status, mfa_secret, mfa_enabled,
  COALESCE(permission_group_id::text,''), failed_attempts, locked_until, last_login_at, created_at, updated_at
FROM local_users WHERE tenant_id=$1 AND permission_group_id::text=$2 ORDER BY username`, tenantID, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LocalUser{}
	for rows.Next() {
		var u LocalUser
		var pgID string
		if err := rows.Scan(&u.UserID, &u.Username, &u.PasswordHash, &u.Role, &u.TenantID, &u.Status, &u.MFASecret, &u.MFAEnabled,
			&pgID, &u.FailedAttempts, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		if pgID != "" {
			u.PermissionGroupID = &pgID
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
