package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

const tenantMembershipColumns = `username, tenant_id, role, created_by, created_at, updated_at`

func scanTenantMembership(row pgx.Row) (*TenantMembership, error) {
	var m TenantMembership
	if err := row.Scan(&m.Username, &m.TenantID, &m.Role, &m.CreatedBy, &m.CreatedAt, &m.UpdatedAt); err != nil {
		return nil, err
	}
	return &m, nil
}

// ListTenantMembershipsForTenant returns additional memberships granted in a tenant.
func (p *Postgres) ListTenantMembershipsForTenant(ctx context.Context, tenantID string) ([]TenantMembership, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+tenantMembershipColumns+`
FROM tenant_memberships WHERE tenant_id=$1 ORDER BY username ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantMembership{}
	for rows.Next() {
		m, err := scanTenantMembership(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// ListTenantMembershipsForUser returns all additional tenant memberships for a user.
func (p *Postgres) ListTenantMembershipsForUser(ctx context.Context, username string) ([]TenantMembership, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+tenantMembershipColumns+`
FROM tenant_memberships WHERE username=$1 ORDER BY tenant_id ASC`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantMembership{}
	for rows.Next() {
		m, err := scanTenantMembership(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// GetTenantMembership returns one user's membership in a tenant or pgx.ErrNoRows.
func (p *Postgres) GetTenantMembership(ctx context.Context, username, tenantID string) (*TenantMembership, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+tenantMembershipColumns+`
FROM tenant_memberships WHERE username=$1 AND tenant_id=$2`, username, tenantID)
	return scanTenantMembership(row)
}

// UpsertTenantMembership creates or updates the role for a user/tenant membership.
func (p *Postgres) UpsertTenantMembership(ctx context.Context, m *TenantMembership, updatedBy string) (*TenantMembership, error) {
	if m == nil || m.Username == "" || m.TenantID == "" {
		return nil, errors.New("username and tenant_id are required")
	}
	if m.TenantID == "default" && m.Role == "" {
		m.Role = "viewer"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO tenant_memberships
(username, tenant_id, role, created_by, updated_at)
VALUES ($1,$2,$3,$4,now())
ON CONFLICT (username, tenant_id) DO UPDATE SET
  role=EXCLUDED.role,
  updated_at=now()
RETURNING `+tenantMembershipColumns,
		m.Username, m.TenantID, m.Role, updatedBy)
	return scanTenantMembership(row)
}

// DeleteTenantMembership revokes a user's membership in a tenant.
func (p *Postgres) DeleteTenantMembership(ctx context.Context, tenantID, username string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM tenant_memberships WHERE tenant_id=$1 AND username=$2`, tenantID, username)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
