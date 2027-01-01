package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RiskRegisterEntry is a tenant-scoped risk register item with a 5x5
// likelihood x impact score and treatment tracking.
type RiskRegisterEntry struct {
	EntryID     string     `json:"entry_id"`
	TenantID    string     `json:"tenant_id,omitempty"`
	Title       string     `json:"title"`
	Description string     `json:"description,omitempty"`
	Category    string     `json:"category,omitempty"`
	Owner       string     `json:"owner,omitempty"`
	Status      string     `json:"status"`
	Likelihood  int        `json:"likelihood"`
	Impact      int        `json:"impact"`
	Score       int        `json:"score"`
	Treatment   string     `json:"treatment,omitempty"`
	AssetRef    string     `json:"asset_ref,omitempty"`
	FindingID   string     `json:"finding_id,omitempty"`
	ReviewDueAt *time.Time `json:"review_due_at,omitempty"`
	CreatedBy   string     `json:"created_by,omitempty"`
	UpdatedBy   string     `json:"updated_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// RiskRegisterFilter narrows tenant risk register listings.
type RiskRegisterFilter struct {
	Status   string
	Owner    string
	MinScore int
	Query    string
}

const riskRegisterColumns = `entry_id::text, tenant_id, title, description, category, owner,
	status, likelihood, impact, score, treatment, asset_ref, finding_id,
	review_due_at, created_by, updated_by, created_at, updated_at`

func scanRiskRegisterEntry(row pgx.Row) (*RiskRegisterEntry, error) {
	var e RiskRegisterEntry
	if err := row.Scan(&e.EntryID, &e.TenantID, &e.Title, &e.Description,
		&e.Category, &e.Owner, &e.Status, &e.Likelihood, &e.Impact, &e.Score,
		&e.Treatment, &e.AssetRef, &e.FindingID, &e.ReviewDueAt,
		&e.CreatedBy, &e.UpdatedBy, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return nil, err
	}
	return &e, nil
}

// ListRiskRegisterEntries returns tenant entries ordered by descending score.
func (p *Postgres) ListRiskRegisterEntries(ctx context.Context, tenantID string, filter RiskRegisterFilter) ([]RiskRegisterEntry, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	args := []any{tenantID}
	query := `SELECT ` + riskRegisterColumns + ` FROM risk_register_entries WHERE tenant_id=$1`
	if filter.Status != "" {
		args = append(args, filter.Status)
		query += ` AND status=$` + fmt.Sprint(len(args))
	}
	if filter.Owner != "" {
		args = append(args, filter.Owner)
		query += ` AND owner=$` + fmt.Sprint(len(args))
	}
	if filter.MinScore > 0 {
		args = append(args, filter.MinScore)
		query += ` AND score >= $` + fmt.Sprint(len(args))
	}
	if filter.Query != "" {
		args = append(args, filter.Query)
		n := fmt.Sprint(len(args))
		query += ` AND (strpos(lower(title), lower($` + n + `)) > 0` +
			` OR strpos(lower(description), lower($` + n + `)) > 0` +
			` OR strpos(lower(category), lower($` + n + `)) > 0` +
			` OR strpos(lower(owner), lower($` + n + `)) > 0)`
	}
	query += ` ORDER BY score DESC, updated_at DESC, entry_id ASC`
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RiskRegisterEntry
	for rows.Next() {
		e, err := scanRiskRegisterEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// GetRiskRegisterEntry returns one tenant entry or pgx.ErrNoRows.
func (p *Postgres) GetRiskRegisterEntry(ctx context.Context, tenantID, entryID string) (*RiskRegisterEntry, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+riskRegisterColumns+`
FROM risk_register_entries WHERE tenant_id=$1 AND entry_id::text=$2`, tenantID, entryID)
	return scanRiskRegisterEntry(row)
}

// CreateRiskRegisterEntry inserts a tenant risk entry and computes its score.
func (p *Postgres) CreateRiskRegisterEntry(ctx context.Context, e *RiskRegisterEntry) (*RiskRegisterEntry, error) {
	if e == nil {
		return nil, errors.New("nil risk register entry")
	}
	if e.TenantID == "" {
		e.TenantID = "default"
	}
	if e.EntryID == "" {
		e.EntryID = uuid.NewString()
	}
	e.Score = e.Likelihood * e.Impact
	row := p.pool.QueryRow(ctx, `INSERT INTO risk_register_entries
(entry_id, tenant_id, title, description, category, owner, status,
 likelihood, impact, score, treatment, asset_ref, finding_id,
 review_due_at, created_by, updated_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
RETURNING `+riskRegisterColumns,
		e.EntryID, e.TenantID, e.Title, e.Description, e.Category, e.Owner,
		e.Status, e.Likelihood, e.Impact, e.Score, e.Treatment, e.AssetRef,
		e.FindingID, e.ReviewDueAt, e.CreatedBy, e.UpdatedBy)
	return scanRiskRegisterEntry(row)
}

// UpdateRiskRegisterEntry replaces mutable fields for a tenant entry.
func (p *Postgres) UpdateRiskRegisterEntry(ctx context.Context, e *RiskRegisterEntry) (*RiskRegisterEntry, error) {
	if e == nil {
		return nil, errors.New("nil risk register entry")
	}
	if e.TenantID == "" {
		e.TenantID = "default"
	}
	e.Score = e.Likelihood * e.Impact
	row := p.pool.QueryRow(ctx, `UPDATE risk_register_entries SET
 title=$3, description=$4, category=$5, owner=$6, status=$7,
 likelihood=$8, impact=$9, score=$10, treatment=$11, asset_ref=$12,
 finding_id=$13, review_due_at=$14, updated_by=$15, updated_at=now()
WHERE tenant_id=$1 AND entry_id::text=$2
RETURNING `+riskRegisterColumns,
		e.TenantID, e.EntryID, e.Title, e.Description, e.Category, e.Owner,
		e.Status, e.Likelihood, e.Impact, e.Score, e.Treatment, e.AssetRef,
		e.FindingID, e.ReviewDueAt, e.UpdatedBy)
	return scanRiskRegisterEntry(row)
}

// DeleteRiskRegisterEntry removes a tenant entry; false when not found.
func (p *Postgres) DeleteRiskRegisterEntry(ctx context.Context, tenantID, entryID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM risk_register_entries WHERE tenant_id=$1 AND entry_id::text=$2`,
		tenantID, entryID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
