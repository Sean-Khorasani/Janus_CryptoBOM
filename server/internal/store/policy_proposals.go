package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrPolicyProposalDecided = errors.New("policy proposal already decided")

// TenantPolicyProposal is a proposed tenant policy profile change awaiting
// maker-checker approval. Approval atomically applies the profile and records
// an immutable revision snapshot.
type TenantPolicyProposal struct {
	ProposalID   string     `json:"proposal_id"`
	TenantID     string     `json:"tenant_id,omitempty"`
	Version      string     `json:"version"`
	Action       string     `json:"action"`
	ProfileJSON  string     `json:"profile_json"`
	Note         string     `json:"note,omitempty"`
	Status       string     `json:"status"`
	RequestedBy  string     `json:"requested_by"`
	RequestedAt  time.Time  `json:"requested_at"`
	DecidedBy    string     `json:"decided_by,omitempty"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	DecisionNote string     `json:"decision_note,omitempty"`
}

const policyProposalColumns = `proposal_id, tenant_id, version, action, profile_json, note, status, requested_by, requested_at, decided_by, decided_at, decision_note`

func scanPolicyProposal(row pgx.Row) (*TenantPolicyProposal, error) {
	var p TenantPolicyProposal
	if err := row.Scan(&p.ProposalID, &p.TenantID, &p.Version, &p.Action, &p.ProfileJSON,
		&p.Note, &p.Status, &p.RequestedBy, &p.RequestedAt, &p.DecidedBy, &p.DecidedAt, &p.DecisionNote); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Postgres) CreateTenantPolicyProposal(ctx context.Context, proposal *TenantPolicyProposal) (*TenantPolicyProposal, error) {
	if proposal == nil {
		return nil, errors.New("nil policy proposal")
	}
	if proposal.TenantID == "" {
		proposal.TenantID = "default"
	}
	if proposal.ProposalID == "" {
		proposal.ProposalID = uuid.NewString()
	}
	if proposal.Action == "" {
		proposal.Action = "update"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO tenant_policy_proposals
(proposal_id, tenant_id, version, action, profile_json, note, status, requested_by)
VALUES ($1,$2,$3,$4,$5,$6,'pending',$7)
RETURNING `+policyProposalColumns,
		proposal.ProposalID, proposal.TenantID, proposal.Version, proposal.Action,
		proposal.ProfileJSON, proposal.Note, proposal.RequestedBy)
	return scanPolicyProposal(row)
}

func (p *Postgres) ListTenantPolicyProposals(ctx context.Context, tenantID, version, status string) ([]TenantPolicyProposal, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	args := []any{tenantID, version, status}
	rows, err := p.pool.Query(ctx, `SELECT `+policyProposalColumns+`
FROM tenant_policy_proposals
WHERE tenant_id=$1 AND ($2='' OR version=$2) AND ($3='' OR status=$3)
ORDER BY requested_at DESC, proposal_id ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TenantPolicyProposal
	for rows.Next() {
		p, err := scanPolicyProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (p *Postgres) GetTenantPolicyProposal(ctx context.Context, tenantID, version, proposalID string) (*TenantPolicyProposal, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+policyProposalColumns+`
FROM tenant_policy_proposals WHERE tenant_id=$1 AND version=$2 AND proposal_id=$3`, tenantID, version, proposalID)
	return scanPolicyProposal(row)
}

// DecideTenantPolicyProposal locks a pending proposal, atomically applies the
// proposed profile/revision when approved, and records the decision metadata.
func (p *Postgres) DecideTenantPolicyProposal(ctx context.Context, tenantID, version, proposalID, decision, actor, note string) (*TenantPolicyProposal, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var profileJSON, status string
	if err := tx.QueryRow(ctx, `SELECT profile_json, status FROM tenant_policy_proposals
WHERE tenant_id=$1 AND version=$2 AND proposal_id=$3 FOR UPDATE`, tenantID, version, proposalID).Scan(&profileJSON, &status); err != nil {
		return nil, err
	}
	if status != "pending" {
		return nil, ErrPolicyProposalDecided
	}
	newStatus := "rejected"
	if decision == "approve" {
		newStatus = "approved"
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_policy_profiles (tenant_id, version, profile_json, updated_by, updated_at)
VALUES ($1,$2,$3,$4,now())
ON CONFLICT (tenant_id, version) DO UPDATE SET profile_json=EXCLUDED.profile_json, updated_by=EXCLUDED.updated_by, updated_at=now()`,
			tenantID, version, profileJSON, actor); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_policy_revisions (tenant_id, version, action, profile_json, changed_by)
VALUES ($1,$2,'approved',$3,$4)`, tenantID, version, profileJSON, actor); err != nil {
			return nil, err
		}
	}
	row := tx.QueryRow(ctx, `UPDATE tenant_policy_proposals
SET status=$4, decided_by=$5, decided_at=now(), decision_note=$6
WHERE tenant_id=$1 AND version=$2 AND proposal_id=$3
RETURNING `+policyProposalColumns, tenantID, version, proposalID, newStatus, actor, note)
	out, err := scanPolicyProposal(row)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}
