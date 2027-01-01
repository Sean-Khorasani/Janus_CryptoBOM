package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// DefaultIdempotencyTTL is how long completed idempotent API responses are
// retained for replay when callers do not specify a TTL.
const DefaultIdempotencyTTL = 24 * time.Hour

// IdempotencyRecord is a stored Idempotency-Key reservation and cached result.
type IdempotencyRecord struct {
	TenantID     string
	KeyHash      string
	Method       string
	Path         string
	RequestHash  string
	StatusCode   int
	ResponseBody []byte
	ContentType  string
	Completed    bool
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

// Idempotency begin outcomes.
const (
	IdempotencyStarted    = "started"
	IdempotencyReplay     = "replay"
	IdempotencyInProgress = "in_progress"
	IdempotencyConflict   = "conflict"
)

const idempotencyColumns = `tenant_id, key_hash, method, path, request_hash, status_code,
	COALESCE(response_body, ''::bytea), content_type, completed, created_at, expires_at`

func scanIdempotencyRecord(row pgx.Row) (*IdempotencyRecord, error) {
	var rec IdempotencyRecord
	if err := row.Scan(&rec.TenantID, &rec.KeyHash, &rec.Method, &rec.Path,
		&rec.RequestHash, &rec.StatusCode, &rec.ResponseBody, &rec.ContentType,
		&rec.Completed, &rec.CreatedAt, &rec.ExpiresAt); err != nil {
		return nil, err
	}
	if rec.ResponseBody == nil {
		rec.ResponseBody = []byte{}
	}
	return &rec, nil
}

func normalizeIdempotencyTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return DefaultIdempotencyTTL
	}
	if ttl > 7*24*time.Hour {
		ttl = 7 * 24 * time.Hour
	}
	return ttl
}

// BeginIdempotencyKey atomically reserves (tenant, keyHash) for a request
// fingerprint (method, path, requestHash) or returns the existing reservation
// state:
//   - started: caller owns a fresh reservation and must execute the handler.
//   - replay: a completed response exists for the identical request fingerprint.
//   - in_progress: an identical request is currently executing (unexpired).
//   - conflict: the key was already used with a different fingerprint.
func (p *Postgres) BeginIdempotencyKey(ctx context.Context, tenantID, keyHash, method, path, requestHash string, now time.Time, ttl time.Duration) (*IdempotencyRecord, string, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl = normalizeIdempotencyTTL(ttl)
	// Bounded opportunistic cleanup of expired rows so the table stays small.
	_, _ = p.pool.Exec(ctx, `DELETE FROM idempotency_keys
WHERE ctid IN (SELECT ctid FROM idempotency_keys WHERE expires_at < $1 LIMIT 200)`, now)

	for attempt := 0; attempt < 2; attempt++ {
		tx, err := p.pool.Begin(ctx)
		if err != nil {
			return nil, "", err
		}
		rollback := func() { _ = tx.Rollback(ctx) }
		if _, err := tx.Exec(ctx, `DELETE FROM idempotency_keys
WHERE tenant_id=$1 AND key_hash=$2 AND expires_at <= $3`, tenantID, keyHash, now); err != nil {
			rollback()
			return nil, "", err
		}
		rec, err := scanIdempotencyRecord(tx.QueryRow(ctx, `INSERT INTO idempotency_keys
(tenant_id, key_hash, method, path, request_hash, status_code, response_body, content_type, completed, created_at, expires_at)
VALUES ($1,$2,$3,$4,$5,0,''::bytea,'application/json',false,$6,$7)
ON CONFLICT (tenant_id, key_hash) DO NOTHING
RETURNING `+idempotencyColumns,
			tenantID, keyHash, method, path, requestHash, now, now.Add(ttl)))
		if err == nil {
			if err := tx.Commit(ctx); err != nil {
				return nil, "", err
			}
			return rec, IdempotencyStarted, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			rollback()
			return nil, "", err
		}
		existing, err := scanIdempotencyRecord(tx.QueryRow(ctx, `SELECT `+idempotencyColumns+`
FROM idempotency_keys WHERE tenant_id=$1 AND key_hash=$2 FOR UPDATE`, tenantID, keyHash))
		if err != nil {
			rollback()
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			return nil, "", err
		}
		if !existing.ExpiresAt.After(now) {
			rollback()
			continue
		}
		if existing.Method != method || existing.Path != path || existing.RequestHash != requestHash {
			rollback()
			return existing, IdempotencyConflict, nil
		}
		state := IdempotencyInProgress
		if existing.Completed {
			state = IdempotencyReplay
		}
		rollback()
		return existing, state, nil
	}
	return nil, "", errors.New("idempotency key reservation contention")
}

// CompleteIdempotencyKey stores the final non-5xx status, body and content type
// so later identical requests replay the result.
func (p *Postgres) CompleteIdempotencyKey(ctx context.Context, tenantID, keyHash string, statusCode int, responseBody []byte, contentType string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if responseBody == nil {
		responseBody = []byte{}
	}
	if contentType == "" {
		contentType = "application/json"
	}
	_, err := p.pool.Exec(ctx, `UPDATE idempotency_keys
SET status_code=$3, response_body=$4, content_type=$5, completed=true
WHERE tenant_id=$1 AND key_hash=$2`,
		tenantID, keyHash, statusCode, responseBody, contentType)
	return err
}

// ReleaseIdempotencyKey deletes an unfinished reservation (used on 5xx/panic so
// clients can retry safely). Completed records are never released.
func (p *Postgres) ReleaseIdempotencyKey(ctx context.Context, tenantID, keyHash string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM idempotency_keys
WHERE tenant_id=$1 AND key_hash=$2 AND completed=false`, tenantID, keyHash)
	return err
}
