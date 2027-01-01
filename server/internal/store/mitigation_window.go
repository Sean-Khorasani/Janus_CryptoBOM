package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MitigationWindow is a tenant-scoped time range annotation for analytics
// trends and migration calendar policy. Kind is "annotation" (trend annotation
// only, default), "blackout" (blocks active non-dry-run migration commands while
// active) or "maintenance" (approved change window; when tenant settings
// enforce_maintenance_windows is true, active migrations require an active
// maintenance window).
type MitigationWindow struct {
	WindowID    string    `json:"window_id"`
	TenantID    string    `json:"tenant_id,omitempty"`
	Label       string    `json:"label"`
	Description string    `json:"description,omitempty"`
	Kind        string    `json:"kind"`
	StartsAt    time.Time `json:"starts_at"`
	EndsAt      time.Time `json:"ends_at"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

const mitigationWindowColumns = `window_id::text, tenant_id, label, description, COALESCE(kind,'annotation'), starts_at, ends_at, created_by, created_at`

func scanMitigationWindow(row pgx.Row) (*MitigationWindow, error) {
	var w MitigationWindow
	if err := row.Scan(&w.WindowID, &w.TenantID, &w.Label, &w.Description, &w.Kind,
		&w.StartsAt, &w.EndsAt, &w.CreatedBy, &w.CreatedAt); err != nil {
		return nil, err
	}
	if w.Kind == "" {
		w.Kind = "annotation"
	}
	return &w, nil
}

// ListMitigationWindows returns tenant windows ordered newest-first,
// optionally filtered to windows overlapping [from, to].
func (p *Postgres) ListMitigationWindows(ctx context.Context, tenantID string, from, to *time.Time) ([]MitigationWindow, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	args := []any{tenantID}
	query := `SELECT ` + mitigationWindowColumns + ` FROM mitigation_windows WHERE tenant_id=$1`
	if from != nil {
		args = append(args, *from)
		query += ` AND ends_at >= $` + fmt.Sprint(len(args))
	}
	if to != nil {
		args = append(args, *to)
		query += ` AND starts_at <= $` + fmt.Sprint(len(args))
	}
	query += ` ORDER BY starts_at DESC, window_id ASC`
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MitigationWindow
	for rows.Next() {
		w, err := scanMitigationWindow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

func (p *Postgres) CreateMitigationWindow(ctx context.Context, w *MitigationWindow) (*MitigationWindow, error) {
	if w == nil {
		return nil, errors.New("nil mitigation window")
	}
	if w.TenantID == "" {
		w.TenantID = "default"
	}
	if w.WindowID == "" {
		w.WindowID = uuid.NewString()
	}
	kind := w.Kind
	if kind == "" {
		kind = "annotation"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO mitigation_windows
(window_id, tenant_id, label, description, kind, starts_at, ends_at, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING `+mitigationWindowColumns,
		w.WindowID, w.TenantID, w.Label, w.Description, kind, w.StartsAt, w.EndsAt, w.CreatedBy)
	return scanMitigationWindow(row)
}

func (p *Postgres) DeleteMitigationWindow(ctx context.Context, tenantID, windowID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM mitigation_windows WHERE tenant_id=$1 AND window_id::text=$2`, tenantID, windowID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
