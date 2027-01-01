package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// CaseAssignmentRule is a tenant-scoped queue assignment rule with an ordered
// round-robin assignee list.
type CaseAssignmentRule struct {
	TenantID  string     `json:"tenant_id,omitempty"`
	Queue     string     `json:"queue"`
	Assignees []string   `json:"assignees"`
	NextIndex int        `json:"-"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

const caseAssignmentRuleColumns = `tenant_id, queue, assignees::text, next_index, updated_by, updated_at`

func scanCaseAssignmentRule(row pgx.Row) (*CaseAssignmentRule, error) {
	var r CaseAssignmentRule
	var raw string
	var updatedAt time.Time
	if err := row.Scan(&r.TenantID, &r.Queue, &raw, &r.NextIndex, &r.UpdatedBy, &updatedAt); err != nil {
		return nil, err
	}
	if raw == "" {
		r.Assignees = []string{}
	} else if err := json.Unmarshal([]byte(raw), &r.Assignees); err != nil {
		return nil, err
	}
	if r.Assignees == nil {
		r.Assignees = []string{}
	}
	r.UpdatedAt = &updatedAt
	return &r, nil
}

// ListCaseAssignmentRules returns tenant queue assignment rules ordered by queue.
func (p *Postgres) ListCaseAssignmentRules(ctx context.Context, tenantID string) ([]CaseAssignmentRule, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+caseAssignmentRuleColumns+`
FROM case_assignment_rules WHERE tenant_id=$1 ORDER BY queue`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CaseAssignmentRule{}
	for rows.Next() {
		rule, err := scanCaseAssignmentRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rule)
	}
	return out, rows.Err()
}

// GetCaseAssignmentRule returns one tenant queue rule or pgx.ErrNoRows.
func (p *Postgres) GetCaseAssignmentRule(ctx context.Context, tenantID, queue string) (*CaseAssignmentRule, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+caseAssignmentRuleColumns+`
FROM case_assignment_rules WHERE tenant_id=$1 AND queue=$2`, tenantID, queue)
	return scanCaseAssignmentRule(row)
}

// UpsertCaseAssignmentRule creates or replaces a queue rule and resets its
// round-robin cursor to the first assignee.
func (p *Postgres) UpsertCaseAssignmentRule(ctx context.Context, rule *CaseAssignmentRule) (*CaseAssignmentRule, error) {
	if rule == nil || rule.Queue == "" {
		return nil, errors.New("queue is required")
	}
	if rule.TenantID == "" {
		rule.TenantID = "default"
	}
	assignees := rule.Assignees
	if assignees == nil {
		assignees = []string{}
	}
	raw, err := json.Marshal(assignees)
	if err != nil {
		return nil, err
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO case_assignment_rules
(tenant_id, queue, assignees, next_index, updated_by)
VALUES ($1,$2,$3::jsonb,0,$4)
ON CONFLICT (tenant_id, queue) DO UPDATE SET
  assignees=EXCLUDED.assignees, next_index=0,
  updated_by=EXCLUDED.updated_by, updated_at=now()
RETURNING `+caseAssignmentRuleColumns,
		rule.TenantID, rule.Queue, string(raw), rule.UpdatedBy)
	return scanCaseAssignmentRule(row)
}

// DeleteCaseAssignmentRule removes a tenant queue rule.
func (p *Postgres) DeleteCaseAssignmentRule(ctx context.Context, tenantID, queue string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM case_assignment_rules WHERE tenant_id=$1 AND queue=$2`, tenantID, queue)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// NextCaseAssignment atomically selects the next round-robin assignee for a
// queue rule and advances its cursor. ok is false when no rule with assignees
// exists for the tenant queue.
func (p *Postgres) NextCaseAssignment(ctx context.Context, tenantID, queue string) (string, bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var assignee string
	err := p.pool.QueryRow(ctx, `UPDATE case_assignment_rules
SET next_index = (next_index + 1) % jsonb_array_length(assignees),
    updated_at = updated_at
WHERE tenant_id=$1 AND queue=$2 AND jsonb_array_length(assignees) > 0
RETURNING assignees->>((next_index - 1 + jsonb_array_length(assignees)) % jsonb_array_length(assignees))`,
		tenantID, queue).Scan(&assignee)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	return assignee, true, nil
}

// AssignSOCCase updates only the assignee of a tenant case and returns the
// refreshed case with approval annotations.
func (p *Postgres) AssignSOCCase(ctx context.Context, tenantID, caseID, assignee, actor string) (*SOCCase, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `UPDATE soc_cases
SET assignee=$3, updated_by=$4, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2`, tenantID, caseID, assignee, actor)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	return p.GetSOCCase(ctx, tenantID, caseID)
}
