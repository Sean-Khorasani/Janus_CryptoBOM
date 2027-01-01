package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrSOCCaseAlreadyVoted indicates an approver already recorded a vote on a case.
var ErrSOCCaseAlreadyVoted = errors.New("approver has already voted on this case")

// CaseApprovalPolicy is a tenant's SOC case approval-chain policy.
type CaseApprovalPolicy struct {
	TenantID          string     `json:"tenant_id,omitempty"`
	RequiredApprovals int        `json:"required_approvals"`
	UpdatedBy         string     `json:"updated_by,omitempty"`
	UpdatedAt         *time.Time `json:"updated_at,omitempty"`
}

// CaseApproval is one recorded approval vote on a case.
type CaseApproval struct {
	TenantID  string    `json:"tenant_id,omitempty"`
	CaseID    string    `json:"case_id"`
	Approver  string    `json:"approver"`
	Decision  string    `json:"decision"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

const caseApprovalPolicyColumns = `tenant_id, required_approvals, updated_by, updated_at`

func scanCaseApprovalPolicy(row pgx.Row) (*CaseApprovalPolicy, error) {
	var p CaseApprovalPolicy
	var updatedAt time.Time
	if err := row.Scan(&p.TenantID, &p.RequiredApprovals, &p.UpdatedBy, &updatedAt); err != nil {
		return nil, err
	}
	p.UpdatedAt = &updatedAt
	return &p, nil
}

// GetCaseApprovalPolicy returns a tenant's approval-chain policy or pgx.ErrNoRows.
func (p *Postgres) GetCaseApprovalPolicy(ctx context.Context, tenantID string) (*CaseApprovalPolicy, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+caseApprovalPolicyColumns+`
FROM case_approval_policies WHERE tenant_id=$1`, tenantID)
	return scanCaseApprovalPolicy(row)
}

// UpsertCaseApprovalPolicy creates or updates a tenant approval-chain policy.
func (p *Postgres) UpsertCaseApprovalPolicy(ctx context.Context, policy *CaseApprovalPolicy) (*CaseApprovalPolicy, error) {
	if policy == nil {
		return nil, errors.New("case approval policy is required")
	}
	if policy.TenantID == "" {
		policy.TenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO case_approval_policies
(tenant_id, required_approvals, updated_by)
VALUES ($1,$2,$3)
ON CONFLICT (tenant_id) DO UPDATE SET
  required_approvals=EXCLUDED.required_approvals,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING `+caseApprovalPolicyColumns,
		policy.TenantID, policy.RequiredApprovals, policy.UpdatedBy)
	return scanCaseApprovalPolicy(row)
}

// DeleteCaseApprovalPolicy removes a tenant approval-chain policy override.
func (p *Postgres) DeleteCaseApprovalPolicy(ctx context.Context, tenantID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM case_approval_policies WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// DeleteCaseApprovals clears approval votes for a tenant case (for example when
// the case re-enters pending_approval for a fresh approval chain).
func (p *Postgres) DeleteCaseApprovals(ctx context.Context, tenantID, caseID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM case_approvals WHERE tenant_id=$1 AND case_id::text=$2`, tenantID, caseID)
	return err
}

// annotateCaseApprovals fills approval votes, approval_count and
// approval_required on pending cases.
func (p *Postgres) annotateCaseApprovals(ctx context.Context, tenantID string, cases []SOCCase) {
	if len(cases) == 0 {
		return
	}
	required := 1
	if policy, err := p.GetCaseApprovalPolicy(ctx, tenantID); err == nil && policy != nil && policy.RequiredApprovals > 0 {
		required = policy.RequiredApprovals
	}
	byCase := map[string][]CaseApproval{}
	rows, err := p.pool.Query(ctx, `SELECT case_id::text, approver, decision, note, created_at FROM case_approvals
WHERE tenant_id=$1 ORDER BY created_at, approver`, tenantID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var caseID string
			a := CaseApproval{TenantID: tenantID}
			if rows.Scan(&caseID, &a.Approver, &a.Decision, &a.Note, &a.CreatedAt) == nil {
				a.CaseID = caseID
				byCase[caseID] = append(byCase[caseID], a)
			}
		}
	}
	for i := range cases {
		cid := cases[i].CaseID
		if votes := byCase[cid]; len(votes) > 0 {
			cases[i].Approvals = votes
		}
		if cases[i].Status != "pending_approval" {
			continue
		}
		cases[i].ApprovalCount = len(byCase[cid])
		cases[i].ApprovalRequired = required
	}
}
