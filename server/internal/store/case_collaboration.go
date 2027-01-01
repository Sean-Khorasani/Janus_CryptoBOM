package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CaseComment is a tenant-scoped SOC case discussion comment with extracted
// @mention usernames.
type CaseComment struct {
	CommentID string    `json:"comment_id"`
	TenantID  string    `json:"tenant_id,omitempty"`
	CaseID    string    `json:"case_id"`
	Actor     string    `json:"actor"`
	Body      string    `json:"body"`
	Mentions  []string  `json:"mentions"`
	CreatedAt time.Time `json:"created_at"`
}

// CaseWatcher is a username subscribed to updates on a tenant SOC case.
type CaseWatcher struct {
	CaseID    string    `json:"case_id"`
	TenantID  string    `json:"tenant_id,omitempty"`
	Username  string    `json:"username"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

const caseCommentColumns = `comment_id::text, tenant_id, case_id::text, actor, body, mentions::text, created_at`

func scanCaseComment(row pgx.Row) (*CaseComment, error) {
	var c CaseComment
	var rawMentions string
	if err := row.Scan(&c.CommentID, &c.TenantID, &c.CaseID, &c.Actor, &c.Body, &rawMentions, &c.CreatedAt); err != nil {
		return nil, err
	}
	if rawMentions == "" {
		c.Mentions = []string{}
	} else if err := json.Unmarshal([]byte(rawMentions), &c.Mentions); err != nil {
		return nil, err
	}
	if c.Mentions == nil {
		c.Mentions = []string{}
	}
	return &c, nil
}

// ListCaseComments returns tenant-scoped case comments oldest-first.
func (p *Postgres) ListCaseComments(ctx context.Context, tenantID, caseID string) ([]CaseComment, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+caseCommentColumns+`
FROM case_comments WHERE tenant_id=$1 AND case_id::text=$2
ORDER BY created_at ASC, comment_id ASC`, tenantID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CaseComment{}
	for rows.Next() {
		c, err := scanCaseComment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// CreateCaseComment inserts a discussion comment for a tenant case.
func (p *Postgres) CreateCaseComment(ctx context.Context, c *CaseComment) (*CaseComment, error) {
	if c == nil || c.CaseID == "" {
		return nil, errors.New("case_id is required")
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	if c.CommentID == "" {
		c.CommentID = uuid.NewString()
	}
	mentions := c.Mentions
	if mentions == nil {
		mentions = []string{}
	}
	rawMentions, err := json.Marshal(mentions)
	if err != nil {
		return nil, err
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO case_comments
(comment_id, tenant_id, case_id, actor, body, mentions)
VALUES ($1,$2,$3::uuid,$4,$5,$6::jsonb)
RETURNING `+caseCommentColumns,
		c.CommentID, c.TenantID, c.CaseID, c.Actor, c.Body, string(rawMentions))
	return scanCaseComment(row)
}

// ListCaseWatchers returns watchers for a tenant case oldest-first.
func (p *Postgres) ListCaseWatchers(ctx context.Context, tenantID, caseID string) ([]CaseWatcher, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT case_id::text, tenant_id, username, created_by, created_at
FROM case_watchers WHERE tenant_id=$1 AND case_id::text=$2
ORDER BY created_at ASC, username ASC`, tenantID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CaseWatcher{}
	for rows.Next() {
		var w CaseWatcher
		if err := rows.Scan(&w.CaseID, &w.TenantID, &w.Username, &w.CreatedBy, &w.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// AddCaseWatcher inserts a case watcher; false means the username was already
// watching the case.
func (p *Postgres) AddCaseWatcher(ctx context.Context, w *CaseWatcher) (bool, error) {
	if w == nil || w.CaseID == "" || w.Username == "" {
		return false, errors.New("case_id and username are required")
	}
	if w.TenantID == "" {
		w.TenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `INSERT INTO case_watchers (case_id, tenant_id, username, created_by)
VALUES ($1::uuid, $2, $3, $4)
ON CONFLICT (case_id, username) DO NOTHING`,
		w.CaseID, w.TenantID, w.Username, w.CreatedBy)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RemoveCaseWatcher deletes a watcher within the caller tenant and case.
func (p *Postgres) RemoveCaseWatcher(ctx context.Context, tenantID, caseID, username string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM case_watchers
WHERE tenant_id=$1 AND case_id::text=$2 AND username=$3`, tenantID, caseID, username)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
