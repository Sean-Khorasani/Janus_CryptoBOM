package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const findingSavedViewColumns = `view_id, tenant_id, name, search, sla_only, min_confidence, sort_col, sort_dir, updated_by, created_at, updated_at`

func scanFindingSavedView(row pgx.Row) (*FindingSavedView, error) {
	var v FindingSavedView
	if err := row.Scan(&v.ViewID, &v.TenantID, &v.Name, &v.Search, &v.SlaOnly,
		&v.MinConfidence, &v.SortCol, &v.SortDir, &v.UpdatedBy, &v.CreatedAt, &v.UpdatedAt); err != nil {
		return nil, err
	}
	return &v, nil
}

// ListFindingSavedViews returns tenant-shared saved finding views by name.
func (p *Postgres) ListFindingSavedViews(ctx context.Context, tenantID string) ([]FindingSavedView, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+findingSavedViewColumns+`
FROM finding_saved_views WHERE tenant_id=$1 ORDER BY name ASC, view_id ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingSavedView
	for rows.Next() {
		v, err := scanFindingSavedView(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

// UpsertFindingSavedView creates or updates a tenant-shared saved view by name.
func (p *Postgres) UpsertFindingSavedView(ctx context.Context, v *FindingSavedView, updatedBy string) (*FindingSavedView, error) {
	if v == nil {
		return nil, errors.New("nil finding saved view")
	}
	if v.TenantID == "" {
		v.TenantID = "default"
	}
	if v.ViewID == "" {
		v.ViewID = uuid.NewString()
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO finding_saved_views
(view_id, tenant_id, name, search, sla_only, min_confidence, sort_col, sort_dir, updated_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (tenant_id, name) DO UPDATE SET
  search=EXCLUDED.search,
  sla_only=EXCLUDED.sla_only,
  min_confidence=EXCLUDED.min_confidence,
  sort_col=EXCLUDED.sort_col,
  sort_dir=EXCLUDED.sort_dir,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING `+findingSavedViewColumns,
		v.ViewID, v.TenantID, v.Name, v.Search, v.SlaOnly, v.MinConfidence,
		v.SortCol, v.SortDir, updatedBy)
	return scanFindingSavedView(row)
}

// DeleteFindingSavedView removes a tenant-scoped saved view; false when missing.
func (p *Postgres) DeleteFindingSavedView(ctx context.Context, tenantID, viewID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM finding_saved_views WHERE tenant_id=$1 AND view_id=$2`, tenantID, viewID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
