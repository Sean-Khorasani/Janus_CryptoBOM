package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DashboardWidget is one panel reference in a saved dashboard layout.
type DashboardWidget struct {
	Type  string `json:"type"`
	Title string `json:"title,omitempty"`
	Width string `json:"width,omitempty"`
}

// CustomDashboard is a tenant-scoped named dashboard layout.
type CustomDashboard struct {
	DashboardID string            `json:"dashboard_id"`
	TenantID    string            `json:"tenant_id,omitempty"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Widgets     []DashboardWidget `json:"widgets"`
	CreatedBy   string            `json:"created_by,omitempty"`
	UpdatedBy   string            `json:"updated_by,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

const customDashboardColumns = `dashboard_id::text, tenant_id, name, description,
	widgets::text, created_by, updated_by, created_at, updated_at`

func scanCustomDashboard(row pgx.Row) (*CustomDashboard, error) {
	var d CustomDashboard
	var raw string
	if err := row.Scan(&d.DashboardID, &d.TenantID, &d.Name, &d.Description,
		&raw, &d.CreatedBy, &d.UpdatedBy, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		d.Widgets = []DashboardWidget{}
	} else if err := json.Unmarshal([]byte(raw), &d.Widgets); err != nil {
		return nil, err
	}
	if d.Widgets == nil {
		d.Widgets = []DashboardWidget{}
	}
	return &d, nil
}

func marshalDashboardWidgets(widgets []DashboardWidget) (string, error) {
	if widgets == nil {
		widgets = []DashboardWidget{}
	}
	b, err := json.Marshal(widgets)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ListCustomDashboards returns caller-tenant dashboards most-recently-updated first.
func (p *Postgres) ListCustomDashboards(ctx context.Context, tenantID string) ([]CustomDashboard, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+customDashboardColumns+`
FROM custom_dashboards WHERE tenant_id=$1
ORDER BY updated_at DESC, name ASC, dashboard_id ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CustomDashboard
	for rows.Next() {
		d, err := scanCustomDashboard(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// GetCustomDashboard returns one tenant dashboard or pgx.ErrNoRows.
func (p *Postgres) GetCustomDashboard(ctx context.Context, tenantID, dashboardID string) (*CustomDashboard, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+customDashboardColumns+`
FROM custom_dashboards WHERE tenant_id=$1 AND dashboard_id::text=$2`, tenantID, dashboardID)
	return scanCustomDashboard(row)
}

// CreateCustomDashboard inserts a tenant dashboard.
func (p *Postgres) CreateCustomDashboard(ctx context.Context, d *CustomDashboard) (*CustomDashboard, error) {
	if d == nil {
		return nil, errors.New("nil custom dashboard")
	}
	if d.TenantID == "" {
		d.TenantID = "default"
	}
	if d.DashboardID == "" {
		d.DashboardID = uuid.NewString()
	}
	raw, err := marshalDashboardWidgets(d.Widgets)
	if err != nil {
		return nil, err
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO custom_dashboards
(dashboard_id, tenant_id, name, description, widgets, created_by, updated_by)
VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7)
RETURNING `+customDashboardColumns,
		d.DashboardID, d.TenantID, d.Name, d.Description, raw, d.CreatedBy, d.UpdatedBy)
	return scanCustomDashboard(row)
}

// UpdateCustomDashboard replaces mutable fields for a tenant dashboard.
func (p *Postgres) UpdateCustomDashboard(ctx context.Context, d *CustomDashboard) (*CustomDashboard, error) {
	if d == nil {
		return nil, errors.New("nil custom dashboard")
	}
	if d.TenantID == "" {
		d.TenantID = "default"
	}
	raw, err := marshalDashboardWidgets(d.Widgets)
	if err != nil {
		return nil, err
	}
	row := p.pool.QueryRow(ctx, `UPDATE custom_dashboards SET
 name=$3, description=$4, widgets=$5::jsonb, updated_by=$6, updated_at=now()
WHERE tenant_id=$1 AND dashboard_id::text=$2
RETURNING `+customDashboardColumns,
		d.TenantID, d.DashboardID, d.Name, d.Description, raw, d.UpdatedBy)
	return scanCustomDashboard(row)
}

// DeleteCustomDashboard removes a tenant dashboard; false when not found.
func (p *Postgres) DeleteCustomDashboard(ctx context.Context, tenantID, dashboardID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM custom_dashboards WHERE tenant_id=$1 AND dashboard_id::text=$2`,
		tenantID, dashboardID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
