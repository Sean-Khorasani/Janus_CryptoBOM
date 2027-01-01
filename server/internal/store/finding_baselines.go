package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// FindingBaseline is a tenant-scoped suppression entry for a finding identity
// (normalized asset_ref + policy_rule_id + algorithm). It can expire or be
// revoked without deleting the audit record.
type FindingBaseline struct {
	BaselineID   string     `json:"baseline_id"`
	TenantID     string     `json:"tenant_id,omitempty"`
	Fingerprint  string     `json:"fingerprint"`
	AssetRef     string     `json:"asset_ref"`
	PolicyRuleID string     `json:"policy_rule_id"`
	Algorithm    string     `json:"algorithm"`
	Reason       string     `json:"reason"`
	Status       string     `json:"status"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	CreatedBy    string     `json:"created_by,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokedBy    string     `json:"revoked_by,omitempty"`
}

const findingBaselineColumns = `baseline_id::text, tenant_id, fingerprint, asset_ref, policy_rule_id, algorithm, reason, expires_at, created_by, created_at, revoked_at, revoked_by`

// activeBaselineExclusionSQL returns a SQL predicate referencing finding alias
// "cf" that excludes findings covered by an unrevoked, unexpired tenant baseline.
func activeBaselineExclusionSQL(tenantExpr string) string {
	return ` AND NOT EXISTS (
		SELECT 1 FROM finding_baselines fb
		WHERE fb.tenant_id = ` + tenantExpr + `
		  AND fb.asset_ref = replace(regexp_replace(cf.asset_ref, '#L[0-9]+$', ''), E'\\', '/')
		  AND fb.policy_rule_id = cf.policy_rule_id
		  AND fb.algorithm = cf.algorithm
		  AND fb.revoked_at IS NULL
		  AND (fb.expires_at IS NULL OR fb.expires_at > now())
	)`
}

func findingBaselineStatus(b *FindingBaseline, now time.Time) string {
	if b.RevokedAt != nil {
		return "revoked"
	}
	if b.ExpiresAt != nil && !b.ExpiresAt.After(now) {
		return "expired"
	}
	return "active"
}

func scanFindingBaseline(row pgx.Row) (*FindingBaseline, error) {
	var b FindingBaseline
	if err := row.Scan(&b.BaselineID, &b.TenantID, &b.Fingerprint, &b.AssetRef, &b.PolicyRuleID,
		&b.Algorithm, &b.Reason, &b.ExpiresAt, &b.CreatedBy, &b.CreatedAt, &b.RevokedAt, &b.RevokedBy); err != nil {
		return nil, err
	}
	b.Status = findingBaselineStatus(&b, time.Now().UTC())
	return &b, nil
}

func (p *Postgres) ListFindingBaselines(ctx context.Context, tenantID string) ([]FindingBaseline, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+findingBaselineColumns+`
FROM finding_baselines WHERE tenant_id=$1 ORDER BY created_at DESC, baseline_id::text ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingBaseline
	for rows.Next() {
		b, err := scanFindingBaseline(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, rows.Err()
}

func (p *Postgres) UpsertFindingBaseline(ctx context.Context, b *FindingBaseline, createdBy string) (*FindingBaseline, error) {
	if b == nil {
		return nil, errors.New("nil finding baseline")
	}
	if b.TenantID == "" {
		b.TenantID = "default"
	}
	if b.BaselineID == "" {
		b.BaselineID = uuid.NewString()
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO finding_baselines
(baseline_id, tenant_id, fingerprint, asset_ref, policy_rule_id, algorithm, reason, expires_at, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (tenant_id, asset_ref, policy_rule_id, algorithm) DO UPDATE SET
  reason=EXCLUDED.reason,
  expires_at=EXCLUDED.expires_at,
  created_by=EXCLUDED.created_by,
  created_at=now(),
  revoked_at=NULL,
  revoked_by=''
RETURNING `+findingBaselineColumns,
		b.BaselineID, b.TenantID, b.Fingerprint, b.AssetRef, b.PolicyRuleID, b.Algorithm,
		b.Reason, b.ExpiresAt, createdBy)
	return scanFindingBaseline(row)
}

func (p *Postgres) RevokeFindingBaseline(ctx context.Context, tenantID, baselineID, revokedBy string) (*FindingBaseline, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `UPDATE finding_baselines
SET revoked_at=COALESCE(revoked_at, now()),
    revoked_by=CASE WHEN revoked_at IS NULL THEN $3 ELSE revoked_by END
WHERE tenant_id=$1 AND baseline_id::text=$2
RETURNING `+findingBaselineColumns, tenantID, baselineID, revokedBy)
	return scanFindingBaseline(row)
}
