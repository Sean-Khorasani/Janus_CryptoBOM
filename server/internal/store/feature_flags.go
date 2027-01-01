package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// TenantFeatureFlags is the persisted per-tenant feature-flag override set.
// Missing keys fall back to the API's known-flag defaults (enabled).
type TenantFeatureFlags struct {
	TenantID  string          `json:"tenant_id"`
	Flags     map[string]bool `json:"flags"`
	UpdatedBy string          `json:"updated_by,omitempty"`
	UpdatedAt time.Time       `json:"updated_at,omitempty"`
}

// GetTenantFeatureFlags returns stored overrides for one tenant; no row yields
// an empty flags map (all defaults remain in effect).
func (p *Postgres) GetTenantFeatureFlags(ctx context.Context, tenantID string) (*TenantFeatureFlags, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	out := &TenantFeatureFlags{TenantID: tenantID, Flags: map[string]bool{}}
	var raw []byte
	var updatedBy string
	var updatedAt time.Time
	err := p.pool.QueryRow(ctx, `SELECT flags, updated_by, updated_at FROM tenant_feature_flags WHERE tenant_id=$1`, tenantID).
		Scan(&raw, &updatedBy, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.Flags); err != nil {
			return nil, err
		}
	}
	if out.Flags == nil {
		out.Flags = map[string]bool{}
	}
	out.UpdatedBy = updatedBy
	out.UpdatedAt = updatedAt
	return out, nil
}

// SetTenantFeatureFlags replaces the stored override map for one tenant.
func (p *Postgres) SetTenantFeatureFlags(ctx context.Context, tenantID string, flags map[string]bool, updatedBy string) (*TenantFeatureFlags, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if flags == nil {
		flags = map[string]bool{}
	}
	raw, err := json.Marshal(flags)
	if err != nil {
		return nil, err
	}
	var updatedAt time.Time
	err = p.pool.QueryRow(ctx, `
INSERT INTO tenant_feature_flags (tenant_id, flags, updated_by, updated_at)
VALUES ($1, $2::jsonb, $3, now())
ON CONFLICT (tenant_id) DO UPDATE SET
  flags = EXCLUDED.flags,
  updated_by = EXCLUDED.updated_by,
  updated_at = now()
RETURNING updated_at`, tenantID, string(raw), updatedBy).Scan(&updatedAt)
	if err != nil {
		return nil, err
	}
	return &TenantFeatureFlags{TenantID: tenantID, Flags: flags, UpdatedBy: updatedBy, UpdatedAt: updatedAt}, nil
}
