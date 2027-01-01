package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// TenantDataKey is a per-tenant AES-256 data encryption key (DEK) wrapped by
// the server's secret-encryption KEK. ciphertext written under envelope format
// "v2:<key_id>:..." records the key_id so retired keys remain usable for
// decrypting existing ciphertext while new writes use the active key.
type TenantDataKey struct {
	TenantID   string     `json:"tenant_id"`
	KeyID      string     `json:"key_id"`
	WrappedKey string     `json:"-"`
	Status     string     `json:"status"`
	CreatedBy  string     `json:"created_by,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	RetiredAt  *time.Time `json:"retired_at,omitempty"`
}

const tenantDataKeyColumns = `tenant_id, key_id, wrapped_key, status, created_by, created_at, retired_at`

func scanTenantDataKey(row pgx.Row) (*TenantDataKey, error) {
	var k TenantDataKey
	if err := row.Scan(&k.TenantID, &k.KeyID, &k.WrappedKey, &k.Status, &k.CreatedBy, &k.CreatedAt, &k.RetiredAt); err != nil {
		return nil, err
	}
	return &k, nil
}

func (p *Postgres) GetActiveTenantDataKey(ctx context.Context, tenantID string) (*TenantDataKey, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+tenantDataKeyColumns+`
FROM tenant_data_keys WHERE tenant_id=$1 AND status='active'`, tenantID)
	return scanTenantDataKey(row)
}

func (p *Postgres) GetTenantDataKey(ctx context.Context, tenantID, keyID string) (*TenantDataKey, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+tenantDataKeyColumns+`
FROM tenant_data_keys WHERE tenant_id=$1 AND key_id=$2`, tenantID, keyID)
	return scanTenantDataKey(row)
}

// CreateOrGetTenantDataKey returns the tenant's active DEK, inserting the
// supplied wrapped key if none exists. A transaction-scoped advisory lock per
// tenant serializes concurrent first-use creation; when another request won
// the race, the existing active key is returned (callers must unwrap the
// returned key's WrappedKey rather than assuming their candidate was stored).
func (p *Postgres) CreateOrGetTenantDataKey(ctx context.Context, tenantID, keyID, wrappedKey, createdBy string) (*TenantDataKey, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "tenant-data-key:"+tenantID); err != nil {
		return nil, err
	}
	existing, err := scanTenantDataKey(tx.QueryRow(ctx, `SELECT `+tenantDataKeyColumns+`
FROM tenant_data_keys WHERE tenant_id=$1 AND status='active'`, tenantID))
	if err == nil && existing != nil {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return existing, nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	created, err := scanTenantDataKey(tx.QueryRow(ctx, `INSERT INTO tenant_data_keys
(tenant_id, key_id, wrapped_key, status, created_by)
VALUES ($1,$2,$3,'active',$4)
RETURNING `+tenantDataKeyColumns, tenantID, keyID, wrappedKey, createdBy))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return created, nil
}

// RotateTenantDataKey retires the current active key (keeping it for
// decrypting existing ciphertext) and activates a new wrapped DEK.
func (p *Postgres) RotateTenantDataKey(ctx context.Context, tenantID, newKeyID, wrappedKey, createdBy string) (*TenantDataKey, *TenantDataKey, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "tenant-data-key:"+tenantID); err != nil {
		return nil, nil, err
	}
	var retired *TenantDataKey
	previous, err := scanTenantDataKey(tx.QueryRow(ctx, `UPDATE tenant_data_keys
SET status='retired', retired_at=now()
WHERE tenant_id=$1 AND status='active'
RETURNING `+tenantDataKeyColumns, tenantID))
	switch {
	case err == nil:
		retired = previous
	case errors.Is(err, pgx.ErrNoRows):
		retired = nil
	default:
		return nil, nil, err
	}
	created, err := scanTenantDataKey(tx.QueryRow(ctx, `INSERT INTO tenant_data_keys
(tenant_id, key_id, wrapped_key, status, created_by)
VALUES ($1,$2,$3,'active',$4)
RETURNING `+tenantDataKeyColumns, tenantID, newKeyID, wrappedKey, createdBy))
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return created, retired, nil
}

// ListTenantDataKeys returns key metadata newest-first (including wrapped keys
// internally; API responses omit WrappedKey via json:"-").
func (p *Postgres) ListTenantDataKeys(ctx context.Context, tenantID string) ([]TenantDataKey, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+tenantDataKeyColumns+`
FROM tenant_data_keys WHERE tenant_id=$1 ORDER BY created_at DESC, key_id DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantDataKey{}
	for rows.Next() {
		var k TenantDataKey
		if err := rows.Scan(&k.TenantID, &k.KeyID, &k.WrappedKey, &k.Status, &k.CreatedBy, &k.CreatedAt, &k.RetiredAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}
