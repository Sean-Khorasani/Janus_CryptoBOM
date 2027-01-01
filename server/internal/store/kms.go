package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// TenantKMSConfig stores a tenant's external KMS inventory connector
// configuration (AWS KMS or Vault Transit). SecretCiphertext (AWS secret access
// key or Vault token) and SessionTokenCiphertext are encrypted at rest and
// never serialized.
type TenantKMSConfig struct {
	TenantID               string     `json:"tenant_id"`
	Provider               string     `json:"provider"`
	BaseURL                string     `json:"base_url,omitempty"`
	Region                 string     `json:"region"`
	AccessKeyID            string     `json:"access_key_id"`
	Mount                  string     `json:"mount,omitempty"`
	Namespace              string     `json:"namespace,omitempty"`
	SecretCiphertext       string     `json:"-"`
	SessionTokenCiphertext string     `json:"-"`
	UpdatedBy              string     `json:"updated_by,omitempty"`
	UpdatedAt              time.Time  `json:"updated_at"`
	LastSyncAt             *time.Time `json:"last_sync_at,omitempty"`
	LastSyncStatus         string     `json:"last_sync_status,omitempty"`
	LastSyncError          string     `json:"last_sync_error,omitempty"`
	LastSyncCount          int        `json:"last_sync_count"`
}

const kmsColumns = `tenant_id, provider, base_url, region, access_key_id, mount, namespace,
  secret_ciphertext, session_token_ciphertext, updated_by, updated_at,
  last_sync_at, last_sync_status, last_sync_error, last_sync_count`

func scanKMSConfig(row pgx.Row) (*TenantKMSConfig, error) {
	var c TenantKMSConfig
	if err := row.Scan(&c.TenantID, &c.Provider, &c.BaseURL, &c.Region, &c.AccessKeyID,
		&c.Mount, &c.Namespace, &c.SecretCiphertext, &c.SessionTokenCiphertext,
		&c.UpdatedBy, &c.UpdatedAt, &c.LastSyncAt, &c.LastSyncStatus, &c.LastSyncError,
		&c.LastSyncCount); err != nil {
		return nil, err
	}
	return &c, nil
}

// GetTenantKMSConfig returns a tenant's external KMS config (pgx.ErrNoRows if absent).
func (p *Postgres) GetTenantKMSConfig(ctx context.Context, tenantID string) (*TenantKMSConfig, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+kmsColumns+`
FROM tenant_kms_configs WHERE tenant_id=$1`, tenantID)
	return scanKMSConfig(row)
}

// UpsertTenantKMSConfig creates or updates a tenant's external KMS config.
func (p *Postgres) UpsertTenantKMSConfig(ctx context.Context, c *TenantKMSConfig) (*TenantKMSConfig, error) {
	if c == nil {
		return nil, errors.New("kms config is required")
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO tenant_kms_configs
(tenant_id, provider, base_url, region, access_key_id, mount, namespace, secret_ciphertext, session_token_ciphertext, updated_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (tenant_id) DO UPDATE SET
  provider=EXCLUDED.provider,
  base_url=EXCLUDED.base_url,
  region=EXCLUDED.region,
  access_key_id=EXCLUDED.access_key_id,
  mount=EXCLUDED.mount,
  namespace=EXCLUDED.namespace,
  secret_ciphertext=EXCLUDED.secret_ciphertext,
  session_token_ciphertext=EXCLUDED.session_token_ciphertext,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING `+kmsColumns,
		c.TenantID, c.Provider, c.BaseURL, c.Region, c.AccessKeyID, c.Mount, c.Namespace,
		c.SecretCiphertext, c.SessionTokenCiphertext, c.UpdatedBy)
	return scanKMSConfig(row)
}

// DeleteTenantKMSConfig removes a tenant's external KMS config.
func (p *Postgres) DeleteTenantKMSConfig(ctx context.Context, tenantID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM tenant_kms_configs WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RecordTenantKMSSync records the outcome of an external KMS inventory sync.
func (p *Postgres) RecordTenantKMSSync(ctx context.Context, tenantID, status, errMsg string, count int, syncedAt time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `UPDATE tenant_kms_configs
SET last_sync_at=$2, last_sync_status=$3, last_sync_error=$4, last_sync_count=$5
WHERE tenant_id=$1`, tenantID, syncedAt, status, errMsg, count)
	return err
}

// TenantKMSKey is one key cached from an external KMS inventory sync.
type TenantKMSKey struct {
	TenantID      string     `json:"tenant_id,omitempty"`
	Provider      string     `json:"provider"`
	KeyID         string     `json:"key_id"`
	ARN           string     `json:"arn,omitempty"`
	AccountID     string     `json:"account_id,omitempty"`
	Description   string     `json:"description,omitempty"`
	KeyManager    string     `json:"key_manager,omitempty"`
	KeyState      string     `json:"key_state,omitempty"`
	KeySpec       string     `json:"key_spec,omitempty"`
	KeyUsage      string     `json:"key_usage,omitempty"`
	Origin        string     `json:"origin,omitempty"`
	Enabled       bool       `json:"enabled"`
	MultiRegion   bool       `json:"multi_region"`
	LatestVersion int        `json:"latest_version"`
	CreationDate  *time.Time `json:"creation_date,omitempty"`
	DeletionDate  *time.Time `json:"deletion_date,omitempty"`
	SyncedAt      time.Time  `json:"synced_at"`
}

const kmsKeyColumns = `tenant_id, provider, key_id, arn, account_id, description,
  key_manager, key_state, key_spec, key_usage, origin, enabled, multi_region,
  latest_version, creation_date, deletion_date, synced_at`

// ReplaceTenantKMSKeys replaces a tenant/provider KMS key inventory in one
// transaction (removing rows no longer present upstream).
func (p *Postgres) ReplaceTenantKMSKeys(ctx context.Context, tenantID, provider string, keys []TenantKMSKey, syncedAt time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seen := make([]string, 0, len(keys))
	for i := range keys {
		k := &keys[i]
		if k.TenantID == "" {
			k.TenantID = tenantID
		}
		if k.Provider == "" {
			k.Provider = provider
		}
		k.SyncedAt = syncedAt
		seen = append(seen, k.KeyID)
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_kms_keys
(tenant_id, provider, key_id, arn, account_id, description, key_manager, key_state,
 key_spec, key_usage, origin, enabled, multi_region, latest_version,
 creation_date, deletion_date, synced_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
ON CONFLICT (tenant_id, provider, key_id) DO UPDATE SET
  arn=EXCLUDED.arn,
  account_id=EXCLUDED.account_id,
  description=EXCLUDED.description,
  key_manager=EXCLUDED.key_manager,
  key_state=EXCLUDED.key_state,
  key_spec=EXCLUDED.key_spec,
  key_usage=EXCLUDED.key_usage,
  origin=EXCLUDED.origin,
  enabled=EXCLUDED.enabled,
  multi_region=EXCLUDED.multi_region,
  latest_version=EXCLUDED.latest_version,
  creation_date=EXCLUDED.creation_date,
  deletion_date=EXCLUDED.deletion_date,
  synced_at=EXCLUDED.synced_at`,
			k.TenantID, k.Provider, k.KeyID, k.ARN, k.AccountID, k.Description, k.KeyManager,
			k.KeyState, k.KeySpec, k.KeyUsage, k.Origin, k.Enabled, k.MultiRegion,
			k.LatestVersion, k.CreationDate, k.DeletionDate, k.SyncedAt); err != nil {
			return err
		}
	}
	if len(seen) == 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM tenant_kms_keys WHERE tenant_id=$1 AND provider=$2`, tenantID, provider); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `DELETE FROM tenant_kms_keys
WHERE tenant_id=$1 AND provider=$2 AND NOT (key_id = ANY($3::text[]))`, tenantID, provider, seen); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListTenantKMSKeys lists cached KMS keys for a tenant (optionally by provider).
func (p *Postgres) ListTenantKMSKeys(ctx context.Context, tenantID, provider string) ([]TenantKMSKey, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+kmsKeyColumns+`
FROM tenant_kms_keys
WHERE tenant_id=$1 AND ($2='' OR provider=$2)
ORDER BY key_id ASC`, tenantID, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantKMSKey{}
	for rows.Next() {
		var k TenantKMSKey
		if err := rows.Scan(&k.TenantID, &k.Provider, &k.KeyID, &k.ARN, &k.AccountID,
			&k.Description, &k.KeyManager, &k.KeyState, &k.KeySpec, &k.KeyUsage, &k.Origin,
			&k.Enabled, &k.MultiRegion, &k.LatestVersion, &k.CreationDate, &k.DeletionDate,
			&k.SyncedAt); err != nil {
			return nil, fmt.Errorf("scan kms key: %w", err)
		}
		out = append(out, k)
	}
	return out, rows.Err()
}
