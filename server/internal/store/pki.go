package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// TenantPKIConfig stores a tenant's external PKI issuance or certificate
// inventory connector configuration (Vault PKI, Venafi TLS Protect Cloud or
// Keyfactor Command). TokenCiphertext (Vault token, Venafi API key or
// Keyfactor API token/password) is encrypted at rest and never serialized.
type TenantPKIConfig struct {
	TenantID              string     `json:"tenant_id"`
	Provider              string     `json:"provider"`
	BaseURL               string     `json:"base_url"`
	Mount                 string     `json:"mount"`
	Role                  string     `json:"role"`
	Username              string     `json:"username,omitempty"`
	TokenCiphertext       string     `json:"-"`
	Namespace             string     `json:"namespace,omitempty"`
	UpdatedBy             string     `json:"updated_by,omitempty"`
	UpdatedAt             time.Time  `json:"updated_at"`
	LastIssuedAt          *time.Time `json:"last_issued_at,omitempty"`
	LastIssuedSerial      string     `json:"last_issued_serial,omitempty"`
	LastIssuedCommonName  string     `json:"last_issued_common_name,omitempty"`
	LastIssueStatus       string     `json:"last_issue_status,omitempty"`
	LastIssueError        string     `json:"last_issue_error,omitempty"`
	LastInventorySyncedAt *time.Time `json:"last_inventory_synced_at,omitempty"`
	LastInventoryStatus   string     `json:"last_inventory_status,omitempty"`
	LastInventoryError    string     `json:"last_inventory_error,omitempty"`
	LastInventoryCount    int        `json:"last_inventory_count"`
}

const pkiColumns = `tenant_id, provider, base_url, mount, role, username, token_ciphertext, namespace,
  updated_by, updated_at, last_issued_at, last_issued_serial, last_issued_common_name,
  last_issue_status, last_issue_error, last_inventory_synced_at, last_inventory_status,
  last_inventory_error, last_inventory_count`

func scanPKIConfig(row pgx.Row) (*TenantPKIConfig, error) {
	var c TenantPKIConfig
	if err := row.Scan(&c.TenantID, &c.Provider, &c.BaseURL, &c.Mount, &c.Role, &c.Username, &c.TokenCiphertext,
		&c.Namespace, &c.UpdatedBy, &c.UpdatedAt, &c.LastIssuedAt, &c.LastIssuedSerial,
		&c.LastIssuedCommonName, &c.LastIssueStatus, &c.LastIssueError,
		&c.LastInventorySyncedAt, &c.LastInventoryStatus, &c.LastInventoryError, &c.LastInventoryCount); err != nil {
		return nil, err
	}
	return &c, nil
}

// GetTenantPKIConfig returns a tenant's external PKI config (pgx.ErrNoRows if absent).
func (p *Postgres) GetTenantPKIConfig(ctx context.Context, tenantID string) (*TenantPKIConfig, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+pkiColumns+`
FROM tenant_pki_configs WHERE tenant_id=$1`, tenantID)
	return scanPKIConfig(row)
}

// UpsertTenantPKIConfig creates or updates a tenant's external PKI config.
func (p *Postgres) UpsertTenantPKIConfig(ctx context.Context, c *TenantPKIConfig) (*TenantPKIConfig, error) {
	if c == nil {
		return nil, errors.New("pki config is required")
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	if c.Mount == "" && (c.Provider == "vault" || c.Provider == "") {
		c.Mount = "pki"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO tenant_pki_configs
(tenant_id, provider, base_url, mount, role, username, token_ciphertext, namespace, updated_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (tenant_id) DO UPDATE SET
  provider=EXCLUDED.provider,
  base_url=EXCLUDED.base_url,
  mount=EXCLUDED.mount,
  role=EXCLUDED.role,
  username=EXCLUDED.username,
  token_ciphertext=EXCLUDED.token_ciphertext,
  namespace=EXCLUDED.namespace,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING `+pkiColumns,
		c.TenantID, c.Provider, c.BaseURL, c.Mount, c.Role, c.Username, c.TokenCiphertext, c.Namespace, c.UpdatedBy)
	return scanPKIConfig(row)
}

// DeleteTenantPKIConfig removes a tenant's external PKI config.
func (p *Postgres) DeleteTenantPKIConfig(ctx context.Context, tenantID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM tenant_pki_configs WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RecordTenantPKIIssue records the outcome of a Vault PKI issuance attempt.
func (p *Postgres) RecordTenantPKIIssue(ctx context.Context, tenantID, status, errMsg, serial, commonName string, issuedAt time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `UPDATE tenant_pki_configs
SET last_issued_at=$2, last_issue_status=$3, last_issue_error=$4,
    last_issued_serial=$5, last_issued_common_name=$6
WHERE tenant_id=$1`, tenantID, issuedAt, status, errMsg, serial, commonName)
	return err
}
