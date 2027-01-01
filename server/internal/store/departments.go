package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Department is a tenant-scoped node in the organization hierarchy.
type Department struct {
	DepartmentID string    `json:"department_id"`
	TenantID     string    `json:"tenant_id,omitempty"`
	ParentID     string    `json:"parent_id,omitempty"`
	Code         string    `json:"code"`
	Name         string    `json:"name"`
	Description  string    `json:"description,omitempty"`
	Manager      string    `json:"manager,omitempty"`
	CostCenter   string    `json:"cost_center,omitempty"`
	Depth        int       `json:"depth"`
	Path         string    `json:"path,omitempty"`
	CreatedBy    string    `json:"created_by,omitempty"`
	UpdatedBy    string    `json:"updated_by,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

const departmentColumns = `department_id::text, tenant_id, COALESCE(parent_id::text,''),
	code, name, description, manager, cost_center, created_by, updated_by,
	created_at, updated_at`

func scanDepartment(row pgx.Row) (*Department, error) {
	var d Department
	if err := row.Scan(&d.DepartmentID, &d.TenantID, &d.ParentID, &d.Code,
		&d.Name, &d.Description, &d.Manager, &d.CostCenter, &d.CreatedBy,
		&d.UpdatedBy, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return nil, err
	}
	return &d, nil
}

// ListDepartments returns tenant departments sorted by name.
func (p *Postgres) ListDepartments(ctx context.Context, tenantID string) ([]Department, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+departmentColumns+`
FROM departments WHERE tenant_id=$1
ORDER BY lower(name) ASC, department_id ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Department
	for rows.Next() {
		d, err := scanDepartment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// GetDepartment returns one tenant department or pgx.ErrNoRows.
func (p *Postgres) GetDepartment(ctx context.Context, tenantID, departmentID string) (*Department, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+departmentColumns+`
FROM departments WHERE tenant_id=$1 AND department_id::text=$2`, tenantID, departmentID)
	return scanDepartment(row)
}

// CreateDepartment inserts a tenant department.
func (p *Postgres) CreateDepartment(ctx context.Context, d *Department) (*Department, error) {
	if d == nil {
		return nil, errors.New("nil department")
	}
	if d.TenantID == "" {
		d.TenantID = "default"
	}
	if d.DepartmentID == "" {
		d.DepartmentID = uuid.NewString()
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO departments
(department_id, tenant_id, parent_id, code, name, description, manager,
 cost_center, created_by, updated_by)
VALUES ($1,$2,NULLIF($3,'')::uuid,$4,$5,$6,$7,$8,$9,$10)
RETURNING `+departmentColumns,
		d.DepartmentID, d.TenantID, d.ParentID, d.Code, d.Name, d.Description,
		d.Manager, d.CostCenter, d.CreatedBy, d.UpdatedBy)
	return scanDepartment(row)
}

// UpdateDepartment updates mutable department fields within the tenant.
func (p *Postgres) UpdateDepartment(ctx context.Context, d *Department) (*Department, error) {
	if d == nil {
		return nil, errors.New("nil department")
	}
	if d.TenantID == "" {
		d.TenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `UPDATE departments SET
 parent_id=NULLIF($3,'')::uuid, code=$4, name=$5, description=$6,
 manager=$7, cost_center=$8, updated_by=$9, updated_at=now()
WHERE tenant_id=$1 AND department_id::text=$2
RETURNING `+departmentColumns,
		d.TenantID, d.DepartmentID, d.ParentID, d.Code, d.Name, d.Description,
		d.Manager, d.CostCenter, d.UpdatedBy)
	return scanDepartment(row)
}

// DeleteDepartment removes a tenant department; false when not found.
func (p *Postgres) DeleteDepartment(ctx context.Context, tenantID, departmentID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM departments WHERE tenant_id=$1 AND department_id::text=$2`,
		tenantID, departmentID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
