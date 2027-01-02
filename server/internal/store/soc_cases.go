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
	CaseID           string         `json:"case_id"`
	TenantID         string         `json:"tenant_id,omitempty"`
	Title            string         `json:"title"`
	Summary          string         `json:"summary,omitempty"`
	Status           string         `json:"status"`
	Priority         string         `json:"priority"`
	Queue            string         `json:"queue"`
	Assignee         string         `json:"assignee,omitempty"`
	DueAt            *time.Time     `json:"due_at,omitempty"`
	Overdue          bool           `json:"overdue"`
	FindingIDs       []string       `json:"finding_ids"`
	EscalatedAt      *time.Time     `json:"escalated_at,omitempty"`
	EscalationCount  int            `json:"escalation_count"`
	ApprovalDecision string         `json:"approval_decision,omitempty"`
	ApprovalBy       string         `json:"approval_by,omitempty"`
	ApprovalAt       *time.Time     `json:"approval_at,omitempty"`
	ApprovalNote     string         `json:"approval_note,omitempty"`
	ApprovalCount    int            `json:"approval_count,omitempty"`
	ApprovalRequired int            `json:"approval_required,omitempty"`
	Approvals        []CaseApproval `json:"approvals,omitempty"`
	MergedIntoCaseID string         `json:"merged_into_case_id,omitempty"`
	MergedAt         *time.Time     `json:"merged_at,omitempty"`
	CreatedBy        string         `json:"created_by,omitempty"`
	UpdatedBy        string         `json:"updated_by,omitempty"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
	ETag             string         `json:"etag,omitempty"`
}

// SOCCaseFilter narrows tenant case listings.
type SOCCaseFilter struct {
	Status        string
	Priority      string
	Queue         string
	Assignee      string
	Overdue       *bool
	Query         string
	DepartmentIDs []string
	Limit         int
	Offset        int
}

// ErrSOCCaseFindingLimit is returned when merging would exceed 50 linked findings.
var ErrSOCCaseFindingLimit = errors.New("merged case exceeds linked finding limit")

// ErrSOCCaseNotFound is returned by BulkUpdateSOCCases when one or more case
// IDs do not exist in the caller's tenant (nothing is updated in that case).
var ErrSOCCaseNotFound = errors.New("SOC case not found")

// SOCCaseBulkPatch holds optional field changes applied atomically to many
// tenant cases by BulkUpdateSOCCases. Nil fields are left unchanged; an empty
// Assignee clears the assignee.
type SOCCaseBulkPatch struct {
	Status   *string
	Priority *string
	Queue    *string
	Assignee *string
}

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

func socCaseFilterQuery(tenantID string, filter SOCCaseFilter) (string, []any) {
	if tenantID == "" {
		tenantID = "default"
	}
	args := []any{tenantID}
	query := ` FROM soc_cases WHERE tenant_id=$1`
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
	if len(filter.DepartmentIDs) > 0 {
		args = append(args, filter.DepartmentIDs)
		n := fmt.Sprint(len(args))
		query += ` AND jsonb_array_length(finding_ids) > 0 AND NOT EXISTS (
			SELECT 1 FROM jsonb_array_elements_text(soc_cases.finding_ids) AS fid(value)
			LEFT JOIN crypto_findings cf ON cf.finding_id = fid.value
			LEFT JOIN assets a ON a.host_uuid = cf.host_uuid AND a.tenant_id = soc_cases.tenant_id
			LEFT JOIN asset_metadata m ON m.host_uuid = a.host_uuid
			WHERE cf.finding_id IS NULL OR a.host_uuid IS NULL OR m.department_id IS NULL
			  OR NOT (m.department_id::text = ANY($` + n + `::text[]))
		)`
	}
	return query, args
}

// ListSOCCases returns tenant cases ordered by priority, due time and recency,
// with optional limit/offset pagination (Limit <= 0 returns all matching rows).
func (p *Postgres) ListSOCCases(ctx context.Context, tenantID string, filter SOCCaseFilter) ([]SOCCase, error) {
	filterSQL, args := socCaseFilterQuery(tenantID, filter)
	query := `SELECT ` + socCaseColumns + filterSQL +
		` ORDER BY CASE priority WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
 due_at ASC NULLS LAST, created_at DESC, case_id ASC`
	if filter.Limit > 0 {
		args = append(args, filter.Limit)
		query += ` LIMIT $` + fmt.Sprint(len(args))
	}
	if filter.Offset > 0 {
		args = append(args, filter.Offset)
		query += ` OFFSET $` + fmt.Sprint(len(args))
	}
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
	if err := rows.Err(); err != nil {
		return nil, err
	}
	p.annotateCaseApprovals(ctx, tenantIDOrDefault(tenantID), out)
	return out, nil
}

func tenantIDOrDefault(tenantID string) string {
	if tenantID == "" {
		return "default"
	}
	return tenantID
}

// CountSOCCases returns the filtered tenant case count for pagination headers.
func (p *Postgres) CountSOCCases(ctx context.Context, tenantID string, filter SOCCaseFilter) (int64, error) {
	filter.Limit = 0
	filter.Offset = 0
	filterSQL, args := socCaseFilterQuery(tenantID, filter)
	var total int64
	if err := p.pool.QueryRow(ctx, `SELECT count(*)`+filterSQL, args...).Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

// GetSOCCase returns one tenant case or pgx.ErrNoRows.
func (p *Postgres) GetSOCCase(ctx context.Context, tenantID, caseID string) (*SOCCase, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+socCaseColumns+`
FROM soc_cases WHERE tenant_id=$1 AND case_id::text=$2`, tenantID, caseID)
	c, err := scanSOCCase(row)
	if err != nil {
		return nil, err
	}
	items := []SOCCase{*c}
	p.annotateCaseApprovals(ctx, tenantID, items)
	return &items[0], nil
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
	saved, err := scanSOCCase(row)
	if err != nil {
		return nil, err
	}
	items := []SOCCase{*saved}
	p.annotateCaseApprovals(ctx, saved.TenantID, items)
	return &items[0], nil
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
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	row := tx.QueryRow(ctx, `UPDATE soc_cases SET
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
	saved, err := scanSOCCase(row)
	if err != nil {
		return nil, err
	}
	if saved.Status == "pending_approval" {
		if _, err := tx.Exec(ctx, `DELETE FROM case_approvals WHERE tenant_id=$1 AND case_id::text=$2`, saved.TenantID, saved.CaseID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	items := []SOCCase{*saved}
	p.annotateCaseApprovals(ctx, saved.TenantID, items)
	return &items[0], nil
}

// BulkUpdateSOCCases atomically applies patch to every listed tenant case.
// All IDs must exist in the caller's tenant (otherwise ErrSOCCaseNotFound is
// returned and nothing is changed); rows are locked FOR UPDATE in one
// transaction. Moving a case into pending_approval from another status resets
// prior approval decision fields and votes, mirroring a single-case update;
// updating other fields on an already-pending case preserves its votes.
func (p *Postgres) BulkUpdateSOCCases(ctx context.Context, tenantID string, caseIDs []string, patch SOCCaseBulkPatch, actor string) ([]SOCCase, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if len(caseIDs) == 0 {
		return nil, errors.New("no case ids provided")
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `SELECT `+socCaseColumns+`
FROM soc_cases WHERE tenant_id=$1 AND case_id::text = ANY($2)
ORDER BY case_id FOR UPDATE`, tenantID, caseIDs)
	if err != nil {
		return nil, err
	}
	existing := make(map[string]SOCCase, len(caseIDs))
	for rows.Next() {
		c, scanErr := scanSOCCase(rows)
		if scanErr != nil {
			rows.Close()
			return nil, scanErr
		}
		existing[c.CaseID] = *c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(existing) != len(caseIDs) {
		return nil, ErrSOCCaseNotFound
	}

	updated := make([]SOCCase, 0, len(caseIDs))
	for _, id := range caseIDs {
		current := existing[id]
		next := current
		if patch.Status != nil {
			next.Status = *patch.Status
		}
		if patch.Priority != nil {
			next.Priority = *patch.Priority
		}
		if patch.Queue != nil {
			next.Queue = *patch.Queue
		}
		if patch.Assignee != nil {
			next.Assignee = *patch.Assignee
		}
		clearApprovals := patch.Status != nil && next.Status == "pending_approval" && current.Status != "pending_approval"
		row := tx.QueryRow(ctx, `UPDATE soc_cases SET
 status=$3, priority=$4, queue=$5, assignee=$6,
 approval_decision = CASE WHEN $7 THEN '' ELSE approval_decision END,
 approval_by = CASE WHEN $7 THEN '' ELSE approval_by END,
 approval_at = CASE WHEN $7 THEN NULL ELSE approval_at END,
 approval_note = CASE WHEN $7 THEN '' ELSE approval_note END,
 updated_by=$8, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2
RETURNING `+socCaseColumns,
			tenantID, id, next.Status, next.Priority, next.Queue, next.Assignee, clearApprovals, actor)
		saved, err := scanSOCCase(row)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrSOCCaseNotFound
			}
			return nil, err
		}
		if clearApprovals {
			if _, err := tx.Exec(ctx, `DELETE FROM case_approvals WHERE tenant_id=$1 AND case_id::text=$2`, tenantID, saved.CaseID); err != nil {
				return nil, err
			}
		}
		updated = append(updated, *saved)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	p.annotateCaseApprovals(ctx, tenantID, updated)
	return updated, nil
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

// DecideSOCCase approves or rejects a pending_approval tenant case with the
// default single-approval policy.
func (p *Postgres) DecideSOCCase(ctx context.Context, tenantID, caseID, decision, actor, note string, decidedAt time.Time) (*SOCCase, error) {
	c, _, err := p.DecideSOCCaseWithPolicy(ctx, tenantID, caseID, decision, actor, note, decidedAt, 1)
	return c, err
}

// DecideSOCCaseWithPolicy records one approval vote and applies the decision
// after requiredApprovals distinct approvals (or immediately on reject).
func (p *Postgres) DecideSOCCaseWithPolicy(ctx context.Context, tenantID, caseID, decision, actor, note string, decidedAt time.Time, requiredApprovals int) (*SOCCase, int, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if requiredApprovals < 1 {
		requiredApprovals = 1
	}
	if requiredApprovals > 5 {
		requiredApprovals = 5
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM soc_cases
WHERE tenant_id=$1 AND case_id::text=$2 FOR UPDATE`, tenantID, caseID).Scan(&status); err != nil {
		return nil, 0, err
	}
	if status != "pending_approval" {
		return nil, 0, pgx.ErrNoRows
	}
	tag, err := tx.Exec(ctx, `INSERT INTO case_approvals (tenant_id, case_id, approver, decision, note, created_at)
VALUES ($1,$2::uuid,$3,$4,$5,$6)
ON CONFLICT (case_id, approver) DO NOTHING`, tenantID, caseID, actor, decision, note, decidedAt)
	if err != nil {
		return nil, 0, err
	}
	if tag.RowsAffected() == 0 {
		return nil, 0, ErrSOCCaseAlreadyVoted
	}
	rows, err := tx.Query(ctx, `SELECT approver, decision, note, created_at FROM case_approvals
WHERE tenant_id=$1 AND case_id::text=$2 ORDER BY created_at, approver`, tenantID, caseID)
	if err != nil {
		return nil, 0, err
	}
	approvals := []CaseApproval{}
	approveCount := 0
	for rows.Next() {
		a := CaseApproval{TenantID: tenantID, CaseID: caseID}
		if err := rows.Scan(&a.Approver, &a.Decision, &a.Note, &a.CreatedAt); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if a.Decision == "approve" {
			approveCount++
		}
		approvals = append(approvals, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	totalCount := len(approvals)
	var row pgx.Row
	switch {
	case decision == "reject":
		row = tx.QueryRow(ctx, `UPDATE soc_cases SET
 status='in_progress', approval_decision='rejected', approval_by=$3, approval_at=$4,
 approval_note=$5, updated_by=$3, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2
RETURNING `+socCaseColumns, tenantID, caseID, actor, decidedAt, note)
	case approveCount >= requiredApprovals:
		row = tx.QueryRow(ctx, `UPDATE soc_cases SET
 status='resolved', approval_decision='approved', approval_by=$3, approval_at=$4,
 approval_note=$5, updated_by=$3, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2
RETURNING `+socCaseColumns, tenantID, caseID, actor, decidedAt, note)
	default:
		row = tx.QueryRow(ctx, `UPDATE soc_cases SET updated_by=$3, updated_at=now()
WHERE tenant_id=$1 AND case_id::text=$2
RETURNING `+socCaseColumns, tenantID, caseID, actor)
	}
	c, err := scanSOCCase(row)
	if err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, 0, err
	}
	c.ApprovalCount = totalCount
	c.ApprovalRequired = requiredApprovals
	c.Approvals = approvals
	return c, totalCount, nil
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
	if _, err := tx.Exec(ctx, `UPDATE case_comments SET case_id=$3::uuid
WHERE tenant_id=$1 AND case_id::text=$2`, tenantID, sourceCaseID, target.CaseID); err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO case_watchers (case_id, tenant_id, username, created_by, created_at)
SELECT $3::uuid, tenant_id, username, created_by, created_at FROM case_watchers
WHERE tenant_id=$1 AND case_id::text=$2
ON CONFLICT (case_id, username) DO NOTHING`, tenantID, sourceCaseID, target.CaseID); err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM case_watchers WHERE tenant_id=$1 AND case_id::text=$2`, tenantID, sourceCaseID); err != nil {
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

// FindFindingIDsOutsideDepartments returns the input finding IDs that are not
// findings in the caller tenant with asset metadata department in the provided
// set (missing, cross-tenant, unassigned and out-of-scope IDs are reported).
func (p *Postgres) FindFindingIDsOutsideDepartments(ctx context.Context, tenantID string, ids, departmentIDs []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if tenantID == "" {
		tenantID = "default"
	}
	if len(departmentIDs) == 0 {
		return append([]string(nil), ids...), nil
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(ctx, `SELECT cf.finding_id
FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid
JOIN asset_metadata m ON m.host_uuid=a.host_uuid
WHERE a.tenant_id=$1 AND cf.finding_id IN (SELECT jsonb_array_elements_text($2::jsonb))
  AND m.department_id IS NOT NULL AND m.department_id::text = ANY($3::text[])`,
		tenantID, string(raw), departmentIDs)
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
	var outside []string
	for _, id := range ids {
		if !found[id] {
			outside = append(outside, id)
		}
	}
	return outside, nil
}

// CaseInDepartmentScope reports whether a tenant case links at least one
// finding and every linked finding belongs to an asset whose metadata
// department is in departmentIDs.
func (p *Postgres) CaseInDepartmentScope(ctx context.Context, tenantID, caseID string, departmentIDs []string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if len(departmentIDs) == 0 {
		return false, nil
	}
	var inScope bool
	err := p.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM soc_cases c
		WHERE c.tenant_id=$1 AND c.case_id::text=$2
		  AND jsonb_array_length(c.finding_ids) > 0
		  AND NOT EXISTS (
			SELECT 1 FROM jsonb_array_elements_text(c.finding_ids) AS fid(value)
			LEFT JOIN crypto_findings cf ON cf.finding_id = fid.value
			LEFT JOIN assets a ON a.host_uuid = cf.host_uuid AND a.tenant_id = c.tenant_id
			LEFT JOIN asset_metadata m ON m.host_uuid = a.host_uuid
			WHERE cf.finding_id IS NULL OR a.host_uuid IS NULL OR m.department_id IS NULL
			  OR NOT (m.department_id::text = ANY($3::text[]))
		  )
	)`, tenantID, caseID, departmentIDs).Scan(&inScope)
	return inScope, err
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
