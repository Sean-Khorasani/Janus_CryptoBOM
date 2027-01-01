package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// CaseSLAPolicy is a tenant/priority-specific SOC case SLA timer policy.
type CaseSLAPolicy struct {
	TenantID                  string     `json:"tenant_id,omitempty"`
	Priority                  string     `json:"priority"`
	ResolutionHours           int        `json:"resolution_hours"`
	EscalationCooldownMinutes int        `json:"escalation_cooldown_minutes"`
	UpdatedBy                 string     `json:"updated_by,omitempty"`
	UpdatedAt                 *time.Time `json:"updated_at,omitempty"`
}

const caseSLAPolicyColumns = `tenant_id, priority, resolution_hours, escalation_cooldown_minutes, updated_by, updated_at`

func scanCaseSLAPolicy(row pgx.Row) (*CaseSLAPolicy, error) {
	var p CaseSLAPolicy
	var updatedAt time.Time
	if err := row.Scan(&p.TenantID, &p.Priority, &p.ResolutionHours,
		&p.EscalationCooldownMinutes, &p.UpdatedBy, &updatedAt); err != nil {
		return nil, err
	}
	p.UpdatedAt = &updatedAt
	return &p, nil
}

// ListCaseSLAPolicies returns stored tenant SLA policy overrides ordered by priority.
func (p *Postgres) ListCaseSLAPolicies(ctx context.Context, tenantID string) ([]CaseSLAPolicy, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+caseSLAPolicyColumns+`
FROM case_sla_policies WHERE tenant_id=$1 ORDER BY priority`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CaseSLAPolicy{}
	for rows.Next() {
		policy, err := scanCaseSLAPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *policy)
	}
	return out, rows.Err()
}

// GetCaseSLAPolicy returns the stored override for one tenant/priority or pgx.ErrNoRows.
func (p *Postgres) GetCaseSLAPolicy(ctx context.Context, tenantID, priority string) (*CaseSLAPolicy, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+caseSLAPolicyColumns+`
FROM case_sla_policies WHERE tenant_id=$1 AND priority=$2`, tenantID, priority)
	return scanCaseSLAPolicy(row)
}

// UpsertCaseSLAPolicy creates or updates a tenant/priority SLA policy override.
func (p *Postgres) UpsertCaseSLAPolicy(ctx context.Context, policy *CaseSLAPolicy) (*CaseSLAPolicy, error) {
	if policy == nil {
		return nil, errors.New("case SLA policy is required")
	}
	if policy.TenantID == "" {
		policy.TenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO case_sla_policies
(tenant_id, priority, resolution_hours, escalation_cooldown_minutes, updated_by)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (tenant_id, priority) DO UPDATE SET
  resolution_hours=EXCLUDED.resolution_hours,
  escalation_cooldown_minutes=EXCLUDED.escalation_cooldown_minutes,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING `+caseSLAPolicyColumns,
		policy.TenantID, policy.Priority, policy.ResolutionHours,
		policy.EscalationCooldownMinutes, policy.UpdatedBy)
	return scanCaseSLAPolicy(row)
}

// DeleteCaseSLAPolicy removes a tenant/priority SLA policy override.
func (p *Postgres) DeleteCaseSLAPolicy(ctx context.Context, tenantID, priority string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM case_sla_policies WHERE tenant_id=$1 AND priority=$2`, tenantID, priority)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
