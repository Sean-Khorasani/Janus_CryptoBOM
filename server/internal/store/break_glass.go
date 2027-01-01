package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// BreakGlassAccount is a short-lived emergency local admin account bound to a
// tenant with an explicit reason, hard expiry and revocation state.
type BreakGlassAccount struct {
	Username  string     `json:"username"`
	TenantID  string     `json:"tenant_id,omitempty"`
	Reason    string     `json:"reason"`
	CreatedBy string     `json:"created_by,omitempty"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// CreateBreakGlassAccount records a break-glass account for an existing local user.
func (p *Postgres) CreateBreakGlassAccount(ctx context.Context, b *BreakGlassAccount) error {
	if b == nil || b.Username == "" || b.Reason == "" || b.ExpiresAt.IsZero() {
		return errors.New("username, reason and expires_at are required")
	}
	if b.TenantID == "" {
		b.TenantID = "default"
	}
	return p.pool.QueryRow(ctx, `INSERT INTO break_glass_accounts
(username, tenant_id, reason, created_by, expires_at)
VALUES ($1,$2,$3,$4,$5)
RETURNING created_at`, b.Username, b.TenantID, b.Reason, b.CreatedBy, b.ExpiresAt).Scan(&b.CreatedAt)
}

// GetBreakGlassAccount returns the break-glass record for a username if present.
func (p *Postgres) GetBreakGlassAccount(ctx context.Context, username string) (*BreakGlassAccount, error) {
	var b BreakGlassAccount
	err := p.pool.QueryRow(ctx, `SELECT username, tenant_id, reason, created_by, expires_at, revoked_at, created_at
FROM break_glass_accounts WHERE username=$1`, username).Scan(
		&b.Username, &b.TenantID, &b.Reason, &b.CreatedBy, &b.ExpiresAt, &b.RevokedAt, &b.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, pgx.ErrNoRows
		}
		return nil, err
	}
	return &b, nil
}

// ListBreakGlassAccounts returns a tenant's break-glass accounts newest-first.
func (p *Postgres) ListBreakGlassAccounts(ctx context.Context, tenantID string) ([]BreakGlassAccount, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT username, tenant_id, reason, created_by, expires_at, revoked_at, created_at
FROM break_glass_accounts WHERE tenant_id=$1 ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BreakGlassAccount{}
	for rows.Next() {
		var b BreakGlassAccount
		if err := rows.Scan(&b.Username, &b.TenantID, &b.Reason, &b.CreatedBy, &b.ExpiresAt, &b.RevokedAt, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// RevokeBreakGlassAccount marks an active unused break-glass account revoked
// and disables the backing local user in one transaction.
func (p *Postgres) RevokeBreakGlassAccount(ctx context.Context, tenantID, username string, revokedAt time.Time) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE break_glass_accounts
SET revoked_at=$3
WHERE tenant_id=$1 AND username=$2 AND revoked_at IS NULL`, tenantID, username, revokedAt)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE local_users SET status='disabled', updated_at=now()
WHERE tenant_id=$1 AND username=$2`, tenantID, username); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}
