package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var errPolicyGitConfigMissing = errors.New("policy git config is required")

// TenantPolicyGitConfig stores a tenant's Git-backed policy source. The access
// token is stored encrypted as TokenCiphertext and never serialized.
type TenantPolicyGitConfig struct {
	TenantID        string     `json:"tenant_id"`
	Provider        string     `json:"provider"`
	BaseURL         string     `json:"base_url,omitempty"`
	Repository      string     `json:"repository"`
	Branch          string     `json:"branch"`
	Path            string     `json:"path"`
	TokenCiphertext string     `json:"-"`
	UpdatedBy       string     `json:"updated_by,omitempty"`
	UpdatedAt       time.Time  `json:"updated_at"`
	LastSyncedAt    *time.Time `json:"last_synced_at,omitempty"`
	LastSyncStatus  string     `json:"last_sync_status,omitempty"`
	LastSyncError   string     `json:"last_sync_error,omitempty"`
	LastCommitSHA   string     `json:"last_commit_sha,omitempty"`
	LastProposalID  string     `json:"last_proposal_id,omitempty"`
}

const policyGitColumns = `tenant_id, provider, base_url, repository, branch, path, token_ciphertext,
  updated_by, updated_at, last_synced_at, last_sync_status, last_sync_error, last_commit_sha, last_proposal_id`

func scanPolicyGitConfig(row pgx.Row) (*TenantPolicyGitConfig, error) {
	var c TenantPolicyGitConfig
	if err := row.Scan(&c.TenantID, &c.Provider, &c.BaseURL, &c.Repository, &c.Branch, &c.Path,
		&c.TokenCiphertext, &c.UpdatedBy, &c.UpdatedAt, &c.LastSyncedAt,
		&c.LastSyncStatus, &c.LastSyncError, &c.LastCommitSHA, &c.LastProposalID); err != nil {
		return nil, err
	}
	return &c, nil
}

// GetTenantPolicyGitConfig returns a tenant's policy Git config (pgx.ErrNoRows if absent).
func (p *Postgres) GetTenantPolicyGitConfig(ctx context.Context, tenantID string) (*TenantPolicyGitConfig, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+policyGitColumns+`
FROM tenant_policy_git_configs WHERE tenant_id=$1`, tenantID)
	return scanPolicyGitConfig(row)
}

// UpsertTenantPolicyGitConfig creates or replaces a tenant's policy Git config.
func (p *Postgres) UpsertTenantPolicyGitConfig(ctx context.Context, c *TenantPolicyGitConfig) (*TenantPolicyGitConfig, error) {
	if c == nil {
		return nil, errPolicyGitConfigMissing
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	if c.Branch == "" {
		c.Branch = "main"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO tenant_policy_git_configs
(tenant_id, provider, base_url, repository, branch, path, token_ciphertext, updated_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (tenant_id) DO UPDATE SET
  provider=EXCLUDED.provider,
  base_url=EXCLUDED.base_url,
  repository=EXCLUDED.repository,
  branch=EXCLUDED.branch,
  path=EXCLUDED.path,
  token_ciphertext=EXCLUDED.token_ciphertext,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING `+policyGitColumns,
		c.TenantID, c.Provider, c.BaseURL, c.Repository, c.Branch, c.Path, c.TokenCiphertext, c.UpdatedBy)
	return scanPolicyGitConfig(row)
}

// DeleteTenantPolicyGitConfig removes a tenant's policy Git config.
func (p *Postgres) DeleteTenantPolicyGitConfig(ctx context.Context, tenantID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM tenant_policy_git_configs WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RecordTenantPolicyGitSync records the outcome of a policy Git sync attempt.
func (p *Postgres) RecordTenantPolicyGitSync(ctx context.Context, tenantID, status, errMsg, commitSHA, proposalID string, syncedAt time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `UPDATE tenant_policy_git_configs
SET last_synced_at=$2, last_sync_status=$3, last_sync_error=$4, last_commit_sha=$5, last_proposal_id=$6
WHERE tenant_id=$1`, tenantID, syncedAt, status, errMsg, commitSHA, proposalID)
	return err
}
