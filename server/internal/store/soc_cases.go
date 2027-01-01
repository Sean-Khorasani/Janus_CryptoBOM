package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SOCCase is a tenant-scoped security operations case with queue, priority,
// optional SLA due time and linked finding IDs.
type SOCCase struct {
	CaseID           string     `json:"case_id"`
	TenantID         string     `json:"tenant_id,omitempty"`
	Title            string     `json:"title"`
	Summary          string     `json:"summary,omitempty"`
	Status           string     `json:"status"`
	Priority         string     `json:"priority"`
	Queue            string     `json:"queue"`
	Assignee         string     `json:"assignee,omitempty"`
	DueAt            *time.Time `json:"due_at,omitempty"`
	Overdue          bool       `json:"overdue"`
	FindingIDs       []string   `json:"finding_ids"`
	EscalatedAt      *time.Time `json:"escalated_at,omitempty"`
	EscalationCount  int        `json:"escalation_count"`
	ApprovalDecision string     `json:"approval_decision,omitempty"`
	ApprovalBy       string     `json:"approval_by,omitempty"`
	ApprovalAt       *time.Time `json:"approval_at,omitempty"`
	ApprovalNote     string     `json:"approval_note,omitempty"`
	MergedIntoCaseID string     `json:"merged_into_case_id,omitempty"`
	MergedAt         *time.Time `json:"merged_at,omitempty"`
	CreatedBy        string     `json:"created_by,omitempty"`
	UpdatedBy        string     `json:"updated_by,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// SOCCaseFilter narrows tenant case listings.
type SOCCaseFilter struct {
	Status   string
	Priority string
	Queue    string
	Assignee string
	Overdue  *bool
	Query    string
}

// ErrSOCCaseFindingLimit is returned when merging would exceed 50 linked findings.
var ErrSOCCaseFindingLimit = errors.New("merged case exceeds linked finding limit")

const socCaseColumns = `case_id::text, tenant_id, title, summary, status, priority,
	queue, assignee, due_at, finding_ids::text, created_by, updated_by,
	created_at, updated_at, escalated_at, escalation_count,
	approval_decision, approval_by, approval_at, approval_note,
	COALESCE(merged_into_case_id::text,''), merged_at`

func socCaseOverdue(status string, dueAt *time.Time, now time.Time) bool {
	return dueAt != nil && status != "resolved" && status != "closed" && dueAt.Before(now)
}

func scanSOCCase(row pgx.Row) (*SOCCase, error) {
	var c SOCCase
	var raw string
	if err := row.Scan(&c.CaseID, &c.TenantID, &c.Title, &c.Summary,
		&c.Status, &c.Priority, &c.Queue, &c.Assignee, &c.DueAt, &raw,
		&c.CreatedBy, &c.UpdatedBy, &c.CreatedAt, &c.UpdatedAt,
		&c.EscalatedAt, &c.EscalationCount,
		&c.ApprovalDecision, &c.ApprovalBy, &c.ApprovalAt, &c.ApprovalNote,
		&c.MergedIntoCaseID, &c.MergedAt); err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		c.FindingIDs = []string{}
	} else if err := json.Unmarshal([]byte(raw), &c.FindingIDs); err != nil {
		return nil, err
	}
	if c.FindingIDs == nil {
		c.FindingIDs = []string{}
	}
	c.Overdue = socCaseOverdue(c.Status, c.DueAt, time.Now().UTC())
	return &c, nil
}

func marshalCaseFindingIDs(ids []string) (string, error) {
	if ids == nil {
		ids = []string{}
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ListSOCCases returns tenant cases ordered by priority, due time and recency.
func (p *Postgres) ListSOCCases(ctx context.Context, tenantID string, filter SOCCaseFilter) ([]SOCCase, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	args := []any{tenantID}
	query := `SELECT ` + socCaseColumns + ` FROM soc_cases WHERE tenant_id=$1`
	if filter.Status != "" {
		args = append(args, filter.Status)
		query += ` AND status=$` + fmt.Sprint(len(args))
	}
	if filter.Priority != "" {
		args = append(args, filter.Priority)
		query += ` AND priority=$` + fmt.Sprint(len(args))
	}
	if filter.Queue != "" {
		args = append(args, filter.Queue)
		query += ` AND queue=$` + fmt.Sprint(len(args))
	}
	if filter.Assignee != "" {
		args = append(args, filter.Assignee)
		query += ` AND assignee=$` + fmt.Sprint(len(args))
	}
	if filter.Overdue != nil {
		if *filter.Overdue {
			query += ` AND status NOT IN ('resolved','closed') AND due_at IS NOT NULL AND due_at < now()`
		} else {
			query += ` AND (status IN ('resolved','closed') OR due_at IS NULL OR due_at >= now())`
		}
	}
	if filter.Query != "" {
		args = append(args, filter.Query)
		n := fmt.Sprint(len(args))
		query += ` AND (strpos(lower(title), lower($` + n + `)) > 0` +
			` OR strpos(lower(summary), lower($` + n + `)) > 0` +
			` OR strpos(lower(queue), lower($` + n + `)) > 0` +
			` OR strpos(lower(assignee), lower($` + n + `)) > 0)`
	}
	query += ` ORDER BY CASE priority WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
 due_at ASC NULLS LAST, created_at DESC, case_id ASC`
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SOCCase
	for rows.Next() {
		c, err := scanSOCCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// GetSOCCase returns one tenant case or pgx.ErrNoRows.
func (p *Postgres) GetSOCCase(ctx context.Context, tenantID, caseID string) (*SOCCase, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+socCaseColumns+`
FROM soc_cases WHERE tenant_id=$1 AND case_id::text=$2`, tenantID, caseID)
	return scanSOCCase(row)
}

// CreateSOCCase inserts a tenant case.
func (p *Postgres) CreateSOCCase(ctx context.Context, c *SOCCase) (*SOCCase, error) {
	if c == nil {
		return nil, errors.New("nil SOC case")
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	if c.CaseID == "" {
		c.CaseID = uuid.NewString()
	}
	raw, err := marshalCaseFindingIDs(c.FindingIDs)
	if err != nil {
		return nil, err
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO soc_cases
(case_id, tenant_id, title, summary, status, priority, queue, assignee,
 due_at, finding_ids, created_by, updated_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12)
RETURNING `+socCaseColumns,
		c.CaseID, c.TenantID, c.Title, c.Summary, c.Status, c.Priority,
		c.Queue, c.Assignee, c.DueAt, raw, c.CreatedBy, c.UpdatedBy)
	return scanSOCCase(row)
}

// UpdateSOCCase replaces mutable fields for a tenant case.
func (p *Postgres) UpdateSOCCase(ctx context.Context, c *SOCCase) (*SOCCase, error) {
	if c == nil {
		return nil, errors.New("nil SOC case")
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	raw, err := marshalCaseFindingIDs(c.FindingIDs)
	if err != nil {
		return nil, err
	}
	row := p.pool.QueryRow(ctx, `UPDATE soc_cases SET
 title=$3, summary=$4, status=$5, priority=$6, queue=$7, assignee=$8,
 due_at=$9, finding_ids=$10::jsonb,
 approval_decision = CASE WHEN $5='pending_approval' THEN '' ELSE approval_decision END,
 approval_by = CASE WHEN $5='pending_approval' THEN '' ELSE approval_by END,
 approval_at = CASE WHEN $5='pending_approval' THEN NULL ELSE approval_at END,
 approval_note = CASE WHEN $5='pending_approval' THEN '' ELSE approval_note END,
 updated_by=$11, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2
RETURNING `+socCaseColumns,
		c.TenantID, c.CaseID, c.Title, c.Summary, c.Status, c.Priority,
		c.Queue, c.Assignee, c.DueAt, raw, c.UpdatedBy)
	return scanSOCCase(row)
}

// DeleteSOCCase removes a tenant case; false when not found.
func (p *Postgres) DeleteSOCCase(ctx context.Context, tenantID, caseID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM soc_cases WHERE tenant_id=$1 AND case_id::text=$2`, tenantID, caseID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// DecideSOCCase approves or rejects a pending_approval tenant case. The
// conditional WHERE ensures concurrent decisions/status edits cannot both win;
// callers map pgx.ErrNoRows to a conflict.
func (p *Postgres) DecideSOCCase(ctx context.Context, tenantID, caseID, decision, actor, note string, decidedAt time.Time) (*SOCCase, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	nextStatus := "in_progress"
	decisionValue := "rejected"
	if decision == "approve" {
		nextStatus = "resolved"
		decisionValue = "approved"
	}
	row := p.pool.QueryRow(ctx, `UPDATE soc_cases SET
 status=$3, approval_decision=$4, approval_by=$5, approval_at=$6,
 approval_note=$7, updated_by=$5, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2 AND status='pending_approval'
RETURNING `+socCaseColumns,
		tenantID, caseID, nextStatus, decisionValue, actor, decidedAt, note)
	return scanSOCCase(row)
}

// MergeSOCCase atomically closes the source case into the target case,
// unioning deduplicated linked finding IDs (max 50) and returning
// (target, source, error). Missing/terminal/merged cases return pgx.ErrNoRows
// or ErrSOCCaseFindingLimit.
func (p *Postgres) MergeSOCCase(ctx context.Context, tenantID, sourceCaseID, targetCaseID, actor string, mergedAt time.Time) (*SOCCase, *SOCCase, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if sourceCaseID == targetCaseID {
		return nil, nil, errors.New("source and target case must differ")
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT `+socCaseColumns+`
FROM soc_cases WHERE tenant_id=$1 AND case_id::text IN ($2,$3)
ORDER BY case_id::text FOR UPDATE`, tenantID, sourceCaseID, targetCaseID)
	if err != nil {
		return nil, nil, err
	}
	var source, target *SOCCase
	for rows.Next() {
		c, err := scanSOCCase(rows)
		if err != nil {
			rows.Close()
			return nil, nil, err
		}
		switch c.CaseID {
		case sourceCaseID:
			source = c
		case targetCaseID:
			target = c
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, err
	}
	rows.Close()
	if source == nil || target == nil {
		return nil, nil, pgx.ErrNoRows
	}
	if source.MergedIntoCaseID != "" || target.MergedIntoCaseID != "" {
		return nil, nil, pgx.ErrNoRows
	}
	if source.Status == "closed" || source.Status == "resolved" || target.Status == "closed" || target.Status == "resolved" {
		return nil, nil, pgx.ErrNoRows
	}
	seen := make(map[string]bool, len(target.FindingIDs)+len(source.FindingIDs))
	merged := make([]string, 0, len(target.FindingIDs)+len(source.FindingIDs))
	for _, list := range [][]string{target.FindingIDs, source.FindingIDs} {
		for _, id := range list {
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			merged = append(merged, id)
		}
	}
	if len(merged) > maxCaseFindingIDsForMerge {
		return nil, nil, ErrSOCCaseFindingLimit
	}
	raw, err := marshalCaseFindingIDs(merged)
	if err != nil {
		return nil, nil, err
	}
	targetRow := tx.QueryRow(ctx, `UPDATE soc_cases SET
 finding_ids=$3::jsonb, updated_by=$4, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2
RETURNING `+socCaseColumns, tenantID, targetCaseID, raw, actor)
	updatedTarget, err := scanSOCCase(targetRow)
	if err != nil {
		return nil, nil, err
	}
	sourceRow := tx.QueryRow(ctx, `UPDATE soc_cases SET
 status='closed', merged_into_case_id=$3::uuid, merged_at=$4,
 updated_by=$5, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2
RETURNING `+socCaseColumns, tenantID, sourceCaseID, target.CaseID, mergedAt, actor)
	updatedSource, err := scanSOCCase(sourceRow)
	if err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE case_evidence SET case_id=$3::uuid
WHERE tenant_id=$1 AND case_id::text=$2`, tenantID, sourceCaseID, target.CaseID); err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE case_ticket_links src SET case_id=$3::uuid
WHERE src.tenant_id=$1 AND src.case_id::text=$2
  AND NOT EXISTS (
    SELECT 1 FROM case_ticket_links dst
    WHERE dst.tenant_id=$1 AND dst.case_id::text=$3
      AND dst.provider=src.provider AND dst.external_key=src.external_key
  )`, tenantID, sourceCaseID, target.CaseID); err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM case_ticket_links src
WHERE src.tenant_id=$1 AND src.case_id::text=$2
  AND EXISTS (
    SELECT 1 FROM case_ticket_links dst
    WHERE dst.tenant_id=$1 AND dst.case_id::text=$3
      AND dst.provider=src.provider AND dst.external_key=src.external_key
  )`, tenantID, sourceCaseID, target.CaseID); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return updatedTarget, updatedSource, nil
}

const maxCaseFindingIDsForMerge = 50

// ClaimOverdueSOCCases atomically marks up to limit overdue open cases for SLA
// escalation, skipping cases escalated after olderThan. Rows are locked with
// FOR UPDATE SKIP LOCKED so concurrent replicas claim disjoint batches.
func (p *Postgres) ClaimOverdueSOCCases(ctx context.Context, now, olderThan time.Time, limit int) ([]SOCCase, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := p.pool.Query(ctx, `
WITH due AS (
  SELECT c.case_id FROM soc_cases c
  LEFT JOIN case_sla_policies p ON p.tenant_id = c.tenant_id AND p.priority = c.priority
  WHERE c.status NOT IN ('resolved','closed')
    AND c.due_at IS NOT NULL AND c.due_at <= $1
    AND (c.escalated_at IS NULL OR c.escalated_at <= COALESCE($1 - make_interval(mins => p.escalation_cooldown_minutes), $2))
  ORDER BY c.due_at ASC, c.case_id ASC
  LIMIT $3
  FOR UPDATE OF c SKIP LOCKED
)
UPDATE soc_cases c SET
  escalated_at = $1, escalation_count = c.escalation_count + 1, updated_at = now()
FROM due WHERE c.case_id = due.case_id
RETURNING c.case_id::text, c.tenant_id, c.title, c.summary, c.status, c.priority,
  c.queue, c.assignee, c.due_at, c.finding_ids::text, c.created_by, c.updated_by,
  c.created_at, c.updated_at, c.escalated_at, c.escalation_count,
  c.approval_decision, c.approval_by, c.approval_at, c.approval_note,
  COALESCE(c.merged_into_case_id::text,''), c.merged_at`,
		now, olderThan, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SOCCase
	for rows.Next() {
		c, err := scanSOCCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// FindMissingTenantFindingIDs returns the input IDs that are not findings in
// the caller tenant. Non-existent and cross-tenant IDs are both reported.
func (p *Postgres) FindMissingTenantFindingIDs(ctx context.Context, tenantID string, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if tenantID == "" {
		tenantID = "default"
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(ctx, `SELECT cf.finding_id
FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid
WHERE a.tenant_id=$1 AND cf.finding_id IN (SELECT jsonb_array_elements_text($2::jsonb))`,
		tenantID, string(raw))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found := make(map[string]bool, len(ids))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		found[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var missing []string
	for _, id := range ids {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	return missing, nil
}
