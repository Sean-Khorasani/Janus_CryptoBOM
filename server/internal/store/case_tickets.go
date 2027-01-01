package store

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CaseTicketLink links a SOC case to an external ITSM ticket (Jira or
// ServiceNow) through a tenant notification route and tracks last-synced status.
type CaseTicketLink struct {
	LinkID                 string     `json:"link_id"`
	TenantID               string     `json:"tenant_id,omitempty"`
	CaseID                 string     `json:"case_id"`
	Provider               string     `json:"provider"`
	RouteID                string     `json:"route_id"`
	ExternalKey            string     `json:"external_key"`
	ExternalURL            string     `json:"external_url,omitempty"`
	ExternalStatus         string     `json:"external_status,omitempty"`
	ExternalStatusCategory string     `json:"external_status_category,omitempty"`
	LastSyncError          string     `json:"last_sync_error,omitempty"`
	LastSyncedAt           *time.Time `json:"last_synced_at,omitempty"`
	CreatedBy              string     `json:"created_by,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

const caseTicketLinkColumns = `link_id::text, tenant_id, case_id::text, provider, route_id, external_key,
  external_url, external_status, external_status_category, last_sync_error, last_synced_at,
  created_by, created_at, updated_at`

const caseTicketLinkColumnsPrefixed = `c.link_id::text, c.tenant_id, c.case_id::text, c.provider, c.route_id, c.external_key,
  c.external_url, c.external_status, c.external_status_category, c.last_sync_error, c.last_synced_at,
  c.created_by, c.created_at, c.updated_at`

func scanCaseTicketLink(row pgx.Row) (*CaseTicketLink, error) {
	var l CaseTicketLink
	if err := row.Scan(&l.LinkID, &l.TenantID, &l.CaseID, &l.Provider, &l.RouteID, &l.ExternalKey,
		&l.ExternalURL, &l.ExternalStatus, &l.ExternalStatusCategory, &l.LastSyncError,
		&l.LastSyncedAt, &l.CreatedBy, &l.CreatedAt, &l.UpdatedAt); err != nil {
		return nil, err
	}
	return &l, nil
}

// ListCaseTicketLinks returns ticket links for a tenant case oldest-first.
func (p *Postgres) ListCaseTicketLinks(ctx context.Context, tenantID, caseID string) ([]CaseTicketLink, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+caseTicketLinkColumns+`
FROM case_ticket_links WHERE tenant_id=$1 AND case_id::text=$2
ORDER BY created_at ASC, link_id ASC`, tenantID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CaseTicketLink{}
	for rows.Next() {
		link, err := scanCaseTicketLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *link)
	}
	return out, rows.Err()
}

// GetCaseTicketLink returns one tenant/case-scoped ticket link.
func (p *Postgres) GetCaseTicketLink(ctx context.Context, tenantID, caseID, linkID string) (*CaseTicketLink, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+caseTicketLinkColumns+`
FROM case_ticket_links WHERE tenant_id=$1 AND case_id::text=$2 AND link_id::text=$3`, tenantID, caseID, linkID)
	return scanCaseTicketLink(row)
}

// CreateCaseTicketLink inserts a ticket link (unique per case/provider/external_key).
func (p *Postgres) CreateCaseTicketLink(ctx context.Context, l *CaseTicketLink) (*CaseTicketLink, error) {
	if l == nil || l.CaseID == "" || l.Provider == "" || l.ExternalKey == "" || l.RouteID == "" {
		return nil, errors.New("case_id, provider, route_id and external_key are required")
	}
	if l.TenantID == "" {
		l.TenantID = "default"
	}
	if l.LinkID == "" {
		l.LinkID = uuid.NewString()
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO case_ticket_links
(link_id, tenant_id, case_id, provider, route_id, external_key, external_url, external_status,
 external_status_category, last_sync_error, last_synced_at, created_by)
VALUES ($1::uuid,$2,$3::uuid,$4,$5,$6,$7,$8,$9,$10,$11,$12)
RETURNING `+caseTicketLinkColumns,
		l.LinkID, l.TenantID, l.CaseID, l.Provider, l.RouteID, l.ExternalKey, l.ExternalURL,
		l.ExternalStatus, l.ExternalStatusCategory, l.LastSyncError, l.LastSyncedAt, l.CreatedBy)
	return scanCaseTicketLink(row)
}

// UpdateCaseTicketLinkSync records a sync attempt/result for a ticket link.
func (p *Postgres) UpdateCaseTicketLinkSync(ctx context.Context, tenantID, caseID, linkID, status, category, externalURL, syncError string, syncedAt time.Time) (*CaseTicketLink, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `UPDATE case_ticket_links
SET external_status=$4, external_status_category=$5, external_url=$6, last_sync_error=$7,
    last_synced_at=$8, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2 AND link_id::text=$3
RETURNING `+caseTicketLinkColumns,
		tenantID, caseID, linkID, status, category, externalURL, syncError, syncedAt)
	return scanCaseTicketLink(row)
}

// ClaimDueCaseTicketLinks leases due ticket links to a background sync worker
// by advancing last_synced_at, without blocking on rows already being processed.
func (p *Postgres) ClaimDueCaseTicketLinks(ctx context.Context, olderThan time.Time, limit int) ([]CaseTicketLink, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	// Use a materialized CTE joined with FROM rather than an IN subquery with
	// FOR UPDATE SKIP LOCKED: a semi-join subquery can be re-scanned per outer
	// row by the planner, letting SKIP LOCKED skip rows this same command has
	// just locked and returning more than limit rows.
	rows, err := p.pool.Query(ctx, `WITH due AS MATERIALIZED (
  SELECT link_id FROM case_ticket_links
  WHERE last_synced_at IS NULL OR last_synced_at < $1
  ORDER BY last_synced_at NULLS FIRST, created_at ASC
  LIMIT $2
  FOR UPDATE SKIP LOCKED
)
UPDATE case_ticket_links c
SET last_synced_at = now(), updated_at = now()
FROM due
WHERE c.link_id = due.link_id
RETURNING `+caseTicketLinkColumnsPrefixed, olderThan, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CaseTicketLink{}
	for rows.Next() {
		link, err := scanCaseTicketLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *link)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, rows.Err()
}

// DeleteCaseTicketLink removes a ticket link within the tenant/case scope.
func (p *Postgres) DeleteCaseTicketLink(ctx context.Context, tenantID, caseID, linkID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM case_ticket_links
WHERE tenant_id=$1 AND case_id::text=$2 AND link_id::text=$3`, tenantID, caseID, linkID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
