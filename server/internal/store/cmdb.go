package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// TenantCMDBConfig stores a tenant's CMDB inventory connector configuration.
// PasswordCiphertext is encrypted at rest and never serialized.
type TenantCMDBConfig struct {
	TenantID           string     `json:"tenant_id"`
	Provider           string     `json:"provider"`
	BaseURL            string     `json:"base_url"`
	Resource           string     `json:"resource"`
	Query              string     `json:"query,omitempty"`
	Username           string     `json:"username"`
	PasswordCiphertext string     `json:"-"`
	FieldMapping       string     `json:"field_mapping,omitempty"`
	UpdatedBy          string     `json:"updated_by,omitempty"`
	UpdatedAt          time.Time  `json:"updated_at"`
	LastSyncedAt       *time.Time `json:"last_synced_at,omitempty"`
	LastSyncStatus     string     `json:"last_sync_status,omitempty"`
	LastSyncError      string     `json:"last_sync_error,omitempty"`
	LastMatched        int        `json:"last_matched"`
	LastUpdated        int        `json:"last_updated"`
	LastUnmatched      int        `json:"last_unmatched"`
	LastSkipped        int        `json:"last_skipped"`
}

const cmdbColumns = `tenant_id, provider, base_url, resource, query, username, password_ciphertext,
  field_mapping, updated_by, updated_at, last_synced_at, last_sync_status, last_sync_error,
  last_matched, last_updated, last_unmatched, last_skipped`

func scanCMDBConfig(row pgx.Row) (*TenantCMDBConfig, error) {
	var c TenantCMDBConfig
	if err := row.Scan(&c.TenantID, &c.Provider, &c.BaseURL, &c.Resource, &c.Query, &c.Username,
		&c.PasswordCiphertext, &c.FieldMapping, &c.UpdatedBy, &c.UpdatedAt, &c.LastSyncedAt,
		&c.LastSyncStatus, &c.LastSyncError, &c.LastMatched, &c.LastUpdated, &c.LastUnmatched, &c.LastSkipped); err != nil {
		return nil, err
	}
	return &c, nil
}

// GetTenantCMDBConfig returns a tenant's CMDB connector config (pgx.ErrNoRows if absent).
func (p *Postgres) GetTenantCMDBConfig(ctx context.Context, tenantID string) (*TenantCMDBConfig, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+cmdbColumns+`
FROM tenant_cmdb_configs WHERE tenant_id=$1`, tenantID)
	return scanCMDBConfig(row)
}

// UpsertTenantCMDBConfig creates or updates a tenant's CMDB connector config.
func (p *Postgres) UpsertTenantCMDBConfig(ctx context.Context, c *TenantCMDBConfig) (*TenantCMDBConfig, error) {
	if c == nil {
		return nil, errors.New("cmdb config is required")
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO tenant_cmdb_configs
(tenant_id, provider, base_url, resource, query, username, password_ciphertext, field_mapping, updated_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (tenant_id) DO UPDATE SET
  provider=EXCLUDED.provider,
  base_url=EXCLUDED.base_url,
  resource=EXCLUDED.resource,
  query=EXCLUDED.query,
  username=EXCLUDED.username,
  password_ciphertext=EXCLUDED.password_ciphertext,
  field_mapping=EXCLUDED.field_mapping,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING `+cmdbColumns,
		c.TenantID, c.Provider, c.BaseURL, c.Resource, c.Query, c.Username, c.PasswordCiphertext, c.FieldMapping, c.UpdatedBy)
	return scanCMDBConfig(row)
}

// DeleteTenantCMDBConfig removes a tenant's CMDB connector config.
func (p *Postgres) DeleteTenantCMDBConfig(ctx context.Context, tenantID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM tenant_cmdb_configs WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RecordTenantCMDBSync records the outcome of a CMDB inventory sync attempt.
func (p *Postgres) RecordTenantCMDBSync(ctx context.Context, tenantID, status, errMsg string, matched, updated, unmatched, skipped int, syncedAt time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `UPDATE tenant_cmdb_configs
SET last_synced_at=$2, last_sync_status=$3, last_sync_error=$4,
    last_matched=$5, last_updated=$6, last_unmatched=$7, last_skipped=$8
WHERE tenant_id=$1`, tenantID, syncedAt, status, errMsg, matched, updated, unmatched, skipped)
	return err
}
