package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CaseEvidence is a sanitized plain-text note or link attached to a SOC case.
type CaseEvidence struct {
	EvidenceID string    `json:"evidence_id"`
	TenantID   string    `json:"tenant_id,omitempty"`
	CaseID     string    `json:"case_id"`
	Kind       string    `json:"kind"`
	Label      string    `json:"label,omitempty"`
	Content    string    `json:"content"`
	CreatedBy  string    `json:"created_by,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

const caseEvidenceColumns = `evidence_id::text, tenant_id, case_id::text, kind, label, content, created_by, created_at`

func scanCaseEvidence(row pgx.Row) (*CaseEvidence, error) {
	var e CaseEvidence
	if err := row.Scan(&e.EvidenceID, &e.TenantID, &e.CaseID, &e.Kind, &e.Label, &e.Content, &e.CreatedBy, &e.CreatedAt); err != nil {
		return nil, err
	}
	return &e, nil
}

// ListCaseEvidence returns a tenant case's evidence oldest-first.
func (p *Postgres) ListCaseEvidence(ctx context.Context, tenantID, caseID string) ([]CaseEvidence, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+caseEvidenceColumns+`
FROM case_evidence WHERE tenant_id=$1 AND case_id::text=$2
ORDER BY created_at ASC, evidence_id ASC`, tenantID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CaseEvidence{}
	for rows.Next() {
		e, err := scanCaseEvidence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// CreateCaseEvidence inserts evidence for a tenant case.
func (p *Postgres) CreateCaseEvidence(ctx context.Context, e *CaseEvidence) (*CaseEvidence, error) {
	if e == nil || e.CaseID == "" {
		return nil, errors.New("case_id is required")
	}
	if e.TenantID == "" {
		e.TenantID = "default"
	}
	if e.EvidenceID == "" {
		e.EvidenceID = uuid.NewString()
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO case_evidence
(evidence_id, tenant_id, case_id, kind, label, content, created_by)
VALUES ($1,$2,$3::uuid,$4,$5,$6,$7)
RETURNING `+caseEvidenceColumns,
		e.EvidenceID, e.TenantID, e.CaseID, e.Kind, e.Label, e.Content, e.CreatedBy)
	return scanCaseEvidence(row)
}

// DeleteCaseEvidence removes evidence within the caller tenant.
func (p *Postgres) DeleteCaseEvidence(ctx context.Context, tenantID, evidenceID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM case_evidence WHERE tenant_id=$1 AND evidence_id::text=$2`, tenantID, evidenceID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
