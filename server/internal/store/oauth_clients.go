package store

import (
	"context"
	"time"
)

// OAuthClient is a tenant-scoped OAuth 2.0 client-credentials client. Only the
// SHA-256 hash of the client secret is persisted; plaintext is shown once on
// creation.
type OAuthClient struct {
	ClientID          string     `json:"client_id"`
	TenantID          string     `json:"tenant_id"`
	Name              string     `json:"name"`
	SecretPrefix      string     `json:"secret_prefix,omitempty"`
	SecretHash        string     `json:"-"`
	Role              string     `json:"role"`
	PermissionGroupID *string    `json:"permission_group_id,omitempty"`
	TokenTTLSeconds   int        `json:"token_ttl_seconds"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	CreatedBy         string     `json:"created_by,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
}

const oauthClientColumns = `client_id, tenant_id, name, secret_prefix, secret_hash, role,
COALESCE(permission_group_id::text,''), token_ttl_seconds, revoked_at, created_by, created_at, last_used_at`

func scanOAuthClient(row agentBulkRowScanner) (*OAuthClient, error) {
	var c OAuthClient
	var permissionGroupID string
	if err := row.Scan(&c.ClientID, &c.TenantID, &c.Name, &c.SecretPrefix, &c.SecretHash, &c.Role,
		&permissionGroupID, &c.TokenTTLSeconds, &c.RevokedAt, &c.CreatedBy, &c.CreatedAt, &c.LastUsedAt); err != nil {
		return nil, err
	}
	if permissionGroupID != "" {
		c.PermissionGroupID = &permissionGroupID
	}
	return &c, nil
}

func (p *Postgres) CreateOAuthClient(ctx context.Context, c *OAuthClient) error {
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	if c.Role == "" {
		c.Role = "viewer"
	}
	if c.TokenTTLSeconds <= 0 {
		c.TokenTTLSeconds = 3600
	}
	var groupParam any
	if c.PermissionGroupID != nil {
		groupParam = *c.PermissionGroupID
	}
	return p.pool.QueryRow(ctx, `INSERT INTO oauth_clients
(client_id, tenant_id, name, secret_prefix, secret_hash, role, permission_group_id, token_ttl_seconds, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7::uuid,$8,$9)
RETURNING created_at`,
		c.ClientID, c.TenantID, c.Name, c.SecretPrefix, c.SecretHash, c.Role, groupParam,
		c.TokenTTLSeconds, c.CreatedBy).Scan(&c.CreatedAt)
}

func (p *Postgres) ListOAuthClients(ctx context.Context, tenantID string) ([]OAuthClient, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+oauthClientColumns+`
FROM oauth_clients WHERE tenant_id=$1 ORDER BY created_at DESC, client_id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OAuthClient{}
	for rows.Next() {
		c, err := scanOAuthClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (p *Postgres) GetOAuthClientByID(ctx context.Context, clientID string) (*OAuthClient, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+oauthClientColumns+`
FROM oauth_clients WHERE client_id=$1`, clientID)
	return scanOAuthClient(row)
}

func (p *Postgres) RevokeOAuthClient(ctx context.Context, tenantID, clientID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `UPDATE oauth_clients SET revoked_at=now()
WHERE client_id=$1 AND tenant_id=$2 AND revoked_at IS NULL`, clientID, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (p *Postgres) TouchOAuthClient(ctx context.Context, clientID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE oauth_clients SET last_used_at=now() WHERE client_id=$1`, clientID)
	return err
}
