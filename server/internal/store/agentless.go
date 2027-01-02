package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AgentlessCredential is a tenant-scoped SSH credential used by agentless scan
// targets. Secret material is stored as tenant envelope ciphertext and never
// serialized in API responses.
type AgentlessCredential struct {
	CredentialID         string    `json:"credential_id"`
	TenantID             string    `json:"tenant_id,omitempty"`
	Name                 string    `json:"name"`
	AuthType             string    `json:"auth_type"`
	Username             string    `json:"username"`
	SecretCiphertext     string    `json:"-"`
	PassphraseCiphertext string    `json:"-"`
	SecretConfigured     bool      `json:"secret_configured"`
	PassphraseConfigured bool      `json:"passphrase_configured"`
	CreatedBy            string    `json:"created_by,omitempty"`
	CreatedAt            time.Time `json:"created_at,omitempty"`
	UpdatedAt            time.Time `json:"updated_at,omitempty"`
}

// AgentlessTarget is a host reachable over SSH for agentless inventory jobs.
type AgentlessTarget struct {
	TargetID           string     `json:"target_id"`
	TenantID           string     `json:"tenant_id,omitempty"`
	Name               string     `json:"name"`
	Address            string     `json:"address"`
	Port               int        `json:"port"`
	Protocol           string     `json:"protocol"`
	CredentialID       string     `json:"credential_id,omitempty"`
	HostKeyFingerprint string     `json:"host_key_fingerprint"`
	Enabled            bool       `json:"enabled"`
	CreatedBy          string     `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at,omitempty"`
	UpdatedAt          time.Time  `json:"updated_at,omitempty"`
	LastScanAt         *time.Time `json:"last_scan_at,omitempty"`
	LastScanStatus     string     `json:"last_scan_status,omitempty"`
}

// AgentlessSchedule periodically enqueues agentless scan jobs for a set of
// tenant targets.
type AgentlessSchedule struct {
	ScheduleID      string     `json:"schedule_id"`
	TenantID        string     `json:"tenant_id,omitempty"`
	Name            string     `json:"name"`
	TargetIDs       []string   `json:"target_ids"`
	IntervalMinutes int        `json:"interval_minutes"`
	Enabled         bool       `json:"enabled"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	NextRunAt       *time.Time `json:"next_run_at,omitempty"`
	CreatedBy       string     `json:"created_by,omitempty"`
	CreatedAt       time.Time  `json:"created_at,omitempty"`
	UpdatedAt       time.Time  `json:"updated_at,omitempty"`
}

// AgentlessScanJob is one durable read-only agentless inventory execution.
type AgentlessScanJob struct {
	JobID       string     `json:"job_id"`
	TenantID    string     `json:"tenant_id,omitempty"`
	ScheduleID  string     `json:"schedule_id,omitempty"`
	TargetID    string     `json:"target_id"`
	TargetName  string     `json:"target_name,omitempty"`
	Address     string     `json:"address,omitempty"`
	Status      string     `json:"status"`
	Command     string     `json:"command,omitempty"`
	RequestedBy string     `json:"requested_by,omitempty"`
	Output      string     `json:"output,omitempty"`
	Error       string     `json:"error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
}

const agentlessCredentialColumns = `credential_id::text, tenant_id, name, auth_type, username,
secret_ciphertext, passphrase_ciphertext, created_by, created_at, updated_at`

func scanAgentlessCredential(row agentBulkRowScanner) (*AgentlessCredential, error) {
	var c AgentlessCredential
	if err := row.Scan(&c.CredentialID, &c.TenantID, &c.Name, &c.AuthType, &c.Username,
		&c.SecretCiphertext, &c.PassphraseCiphertext, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.SecretConfigured = c.SecretCiphertext != ""
	c.PassphraseConfigured = c.PassphraseCiphertext != ""
	return &c, nil
}

func (p *Postgres) ListAgentlessCredentialsForTenant(ctx context.Context, tenantID string) ([]AgentlessCredential, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+agentlessCredentialColumns+`
FROM agentless_credentials WHERE tenant_id=$1 ORDER BY name, credential_id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentlessCredential{}
	for rows.Next() {
		c, err := scanAgentlessCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (p *Postgres) GetAgentlessCredentialForTenant(ctx context.Context, tenantID, credentialID string) (*AgentlessCredential, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+agentlessCredentialColumns+`
FROM agentless_credentials WHERE tenant_id=$1 AND credential_id::text=$2`, tenantID, credentialID)
	return scanAgentlessCredential(row)
}

func (p *Postgres) UpsertAgentlessCredentialForTenant(ctx context.Context, tenantID string, c *AgentlessCredential) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if c.CredentialID == "" {
		c.CredentialID = uuid.NewString()
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO agentless_credentials
(credential_id, tenant_id, name, auth_type, username, secret_ciphertext, passphrase_ciphertext, created_by)
VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (credential_id) DO UPDATE SET
  name=EXCLUDED.name,
  auth_type=EXCLUDED.auth_type,
  username=EXCLUDED.username,
  secret_ciphertext=EXCLUDED.secret_ciphertext,
  passphrase_ciphertext=EXCLUDED.passphrase_ciphertext,
  updated_at=now()
WHERE agentless_credentials.tenant_id = EXCLUDED.tenant_id
RETURNING tenant_id, created_by, created_at, updated_at`,
		c.CredentialID, tenantID, c.Name, c.AuthType, c.Username, c.SecretCiphertext,
		c.PassphraseCiphertext, c.CreatedBy).Scan(&c.TenantID, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return err
	}
	c.SecretConfigured = c.SecretCiphertext != ""
	c.PassphraseConfigured = c.PassphraseCiphertext != ""
	return nil
}

func (p *Postgres) DeleteAgentlessCredentialForTenant(ctx context.Context, tenantID, credentialID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM agentless_credentials WHERE tenant_id=$1 AND credential_id::text=$2`, tenantID, credentialID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

const agentlessTargetSelect = `SELECT t.target_id::text, t.tenant_id, t.name, t.address, t.port, t.protocol,
COALESCE(t.credential_id::text,''), t.host_key_fingerprint, t.enabled, t.created_by, t.created_at, t.updated_at,
j.created_at, COALESCE(j.status,'')
FROM agentless_targets t
LEFT JOIN LATERAL (
  SELECT created_at, status FROM agentless_scan_jobs
  WHERE tenant_id=t.tenant_id AND target_id=t.target_id
  ORDER BY created_at DESC, job_id DESC LIMIT 1
) j ON true`

func scanAgentlessTarget(row agentBulkRowScanner) (*AgentlessTarget, error) {
	var t AgentlessTarget
	if err := row.Scan(&t.TargetID, &t.TenantID, &t.Name, &t.Address, &t.Port, &t.Protocol,
		&t.CredentialID, &t.HostKeyFingerprint, &t.Enabled, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt,
		&t.LastScanAt, &t.LastScanStatus); err != nil {
		return nil, err
	}
	return &t, nil
}

func (p *Postgres) ListAgentlessTargetsForTenant(ctx context.Context, tenantID string) ([]AgentlessTarget, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, agentlessTargetSelect+`
WHERE t.tenant_id=$1 ORDER BY t.name, t.target_id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentlessTarget{}
	for rows.Next() {
		t, err := scanAgentlessTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (p *Postgres) GetAgentlessTargetForTenant(ctx context.Context, tenantID, targetID string) (*AgentlessTarget, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, agentlessTargetSelect+`
WHERE t.tenant_id=$1 AND t.target_id::text=$2`, tenantID, targetID)
	return scanAgentlessTarget(row)
}

func (p *Postgres) UpsertAgentlessTargetForTenant(ctx context.Context, tenantID string, t *AgentlessTarget) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if t.TargetID == "" {
		t.TargetID = uuid.NewString()
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO agentless_targets
(target_id, tenant_id, name, address, port, protocol, credential_id, host_key_fingerprint, enabled, created_by)
VALUES ($1::uuid,$2,$3,$4,$5,$6,NULLIF($7,'')::uuid,$8,$9,$10)
ON CONFLICT (target_id) DO UPDATE SET
  name=EXCLUDED.name,
  address=EXCLUDED.address,
  port=EXCLUDED.port,
  protocol=EXCLUDED.protocol,
  credential_id=EXCLUDED.credential_id,
  host_key_fingerprint=EXCLUDED.host_key_fingerprint,
  enabled=EXCLUDED.enabled,
  updated_at=now()
WHERE agentless_targets.tenant_id = EXCLUDED.tenant_id
RETURNING tenant_id, created_by, created_at, updated_at`,
		t.TargetID, tenantID, t.Name, t.Address, t.Port, t.Protocol, t.CredentialID,
		t.HostKeyFingerprint, t.Enabled, t.CreatedBy).Scan(&t.TenantID, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
	return err
}

func (p *Postgres) DeleteAgentlessTargetForTenant(ctx context.Context, tenantID, targetID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM agentless_targets WHERE tenant_id=$1 AND target_id::text=$2`, tenantID, targetID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

const agentlessScheduleColumns = `schedule_id::text, tenant_id, name, target_ids, interval_minutes, enabled,
last_run_at, next_run_at, created_by, created_at, updated_at`

func scanAgentlessSchedule(row agentBulkRowScanner) (*AgentlessSchedule, error) {
	var s AgentlessSchedule
	var targetsRaw []byte
	if err := row.Scan(&s.ScheduleID, &s.TenantID, &s.Name, &targetsRaw, &s.IntervalMinutes, &s.Enabled,
		&s.LastRunAt, &s.NextRunAt, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return nil, err
	}
	if len(targetsRaw) > 0 {
		if err := json.Unmarshal(targetsRaw, &s.TargetIDs); err != nil {
			return nil, err
		}
	}
	if s.TargetIDs == nil {
		s.TargetIDs = []string{}
	}
	return &s, nil
}

func (p *Postgres) ListAgentlessSchedulesForTenant(ctx context.Context, tenantID string) ([]AgentlessSchedule, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+agentlessScheduleColumns+`
FROM agentless_schedules WHERE tenant_id=$1 ORDER BY name, schedule_id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentlessSchedule{}
	for rows.Next() {
		s, err := scanAgentlessSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}

func (p *Postgres) GetAgentlessScheduleForTenant(ctx context.Context, tenantID, scheduleID string) (*AgentlessSchedule, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+agentlessScheduleColumns+`
FROM agentless_schedules WHERE tenant_id=$1 AND schedule_id::text=$2`, tenantID, scheduleID)
	return scanAgentlessSchedule(row)
}

func (p *Postgres) UpsertAgentlessScheduleForTenant(ctx context.Context, tenantID string, s *AgentlessSchedule) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if s.ScheduleID == "" {
		s.ScheduleID = uuid.NewString()
	}
	if s.TargetIDs == nil {
		s.TargetIDs = []string{}
	}
	raw, err := json.Marshal(s.TargetIDs)
	if err != nil {
		return err
	}
	err = p.pool.QueryRow(ctx, `INSERT INTO agentless_schedules
(schedule_id, tenant_id, name, target_ids, interval_minutes, enabled, next_run_at, created_by)
VALUES ($1::uuid,$2,$3,$4::jsonb,$5,$6,$7,$8)
ON CONFLICT (schedule_id) DO UPDATE SET
  name=EXCLUDED.name,
  target_ids=EXCLUDED.target_ids,
  interval_minutes=EXCLUDED.interval_minutes,
  enabled=EXCLUDED.enabled,
  next_run_at=EXCLUDED.next_run_at,
  updated_at=now()
WHERE agentless_schedules.tenant_id = EXCLUDED.tenant_id
RETURNING tenant_id, last_run_at, next_run_at, created_by, created_at, updated_at`,
		s.ScheduleID, tenantID, s.Name, string(raw), s.IntervalMinutes, s.Enabled, s.NextRunAt,
		s.CreatedBy).Scan(&s.TenantID, &s.LastRunAt, &s.NextRunAt, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt)
	return err
}

func (p *Postgres) DeleteAgentlessScheduleForTenant(ctx context.Context, tenantID, scheduleID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM agentless_schedules WHERE tenant_id=$1 AND schedule_id::text=$2`, tenantID, scheduleID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

const agentlessJobSelect = `SELECT j.job_id::text, j.tenant_id, COALESCE(j.schedule_id::text,''), j.target_id::text,
COALESCE(t.name,''), COALESCE(t.address,''), j.status, j.command, j.requested_by, j.output, j.error,
j.created_at, j.started_at, j.finished_at
FROM agentless_scan_jobs j
LEFT JOIN agentless_targets t ON t.target_id=j.target_id AND t.tenant_id=j.tenant_id`

func scanAgentlessJob(row agentBulkRowScanner) (*AgentlessScanJob, error) {
	var j AgentlessScanJob
	if err := row.Scan(&j.JobID, &j.TenantID, &j.ScheduleID, &j.TargetID, &j.TargetName, &j.Address,
		&j.Status, &j.Command, &j.RequestedBy, &j.Output, &j.Error,
		&j.CreatedAt, &j.StartedAt, &j.FinishedAt); err != nil {
		return nil, err
	}
	return &j, nil
}

func (p *Postgres) CreateAgentlessScanJob(ctx context.Context, tenantID string, j *AgentlessScanJob) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if j.JobID == "" {
		j.JobID = uuid.NewString()
	}
	if j.Status == "" {
		j.Status = "queued"
	}
	now := time.Now().UTC()
	err := p.pool.QueryRow(ctx, `INSERT INTO agentless_scan_jobs
(job_id, tenant_id, schedule_id, target_id, status, command, requested_by, created_at)
VALUES ($1::uuid,$2,NULLIF($3,'')::uuid,NULLIF($4,'')::uuid,$5,$6,$7,$8)
RETURNING job_id::text, created_at`,
		j.JobID, tenantID, j.ScheduleID, j.TargetID, j.Status, j.Command, j.RequestedBy, now).
		Scan(&j.JobID, &j.CreatedAt)
	if err != nil {
		return err
	}
	j.TenantID = tenantID
	return nil
}

func (p *Postgres) ListAgentlessScanJobsForTenant(ctx context.Context, tenantID string, limit int) ([]AgentlessScanJob, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := p.pool.Query(ctx, agentlessJobSelect+`
WHERE j.tenant_id=$1 ORDER BY j.created_at DESC, j.job_id DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentlessScanJob{}
	for rows.Next() {
		j, err := scanAgentlessJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *j)
	}
	return out, rows.Err()
}

func (p *Postgres) GetAgentlessScanJobForTenant(ctx context.Context, tenantID, jobID string) (*AgentlessScanJob, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, agentlessJobSelect+`
WHERE j.tenant_id=$1 AND j.job_id::text=$2`, tenantID, jobID)
	return scanAgentlessJob(row)
}

// RunDueAgentlessSchedules enqueues one scan job per enabled target for every
// enabled schedule whose next_run_at is due and advances its next run time.
// Returns the number of jobs enqueued.
func (p *Postgres) RunDueAgentlessSchedules(ctx context.Context, now time.Time) (int, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT schedule_id::text, tenant_id, target_ids, interval_minutes
FROM agentless_schedules
WHERE enabled AND next_run_at IS NOT NULL AND next_run_at <= $1::timestamptz
ORDER BY next_run_at, schedule_id
FOR UPDATE SKIP LOCKED`, now)
	if err != nil {
		return 0, err
	}
	type dueSchedule struct {
		id       string
		tenant   string
		targets  []byte
		interval int
	}
	due := []dueSchedule{}
	for rows.Next() {
		var d dueSchedule
		if err := rows.Scan(&d.id, &d.tenant, &d.targets, &d.interval); err != nil {
			rows.Close()
			return 0, err
		}
		due = append(due, d)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	created := 0
	for _, d := range due {
		var targetIDs []string
		if len(d.targets) > 0 {
			_ = json.Unmarshal(d.targets, &targetIDs)
		}
		for _, targetID := range targetIDs {
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agentless_targets
WHERE tenant_id=$1 AND target_id::text=$2 AND enabled)`, d.tenant, targetID).Scan(&valid); err != nil {
				return 0, err
			}
			if !valid {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO agentless_scan_jobs
(job_id, tenant_id, schedule_id, target_id, status, requested_by, created_at)
VALUES ($1::uuid,$2,$3::uuid,$4::uuid,'queued','schedule',$5::timestamptz)`,
				uuid.NewString(), d.tenant, d.id, targetID, now); err != nil {
				return 0, err
			}
			created++
		}
		if d.interval < 1 {
			d.interval = 1
		}
		nextRun := now.Add(time.Duration(d.interval) * time.Minute)
		if _, err := tx.Exec(ctx, `UPDATE agentless_schedules
SET last_run_at=$1::timestamptz, next_run_at=$2::timestamptz, updated_at=now()
WHERE schedule_id=$3::uuid AND tenant_id=$4`, now, nextRun, d.id, d.tenant); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return created, nil
}

// ClaimNextAgentlessJob atomically marks the oldest queued agentless job as
// running and returns it (nil when no queued jobs exist).
func (p *Postgres) ClaimNextAgentlessJob(ctx context.Context) (*AgentlessScanJob, error) {
	row := p.pool.QueryRow(ctx, `UPDATE agentless_scan_jobs
SET status='running', started_at=now()
WHERE job_id = (
  SELECT job_id FROM agentless_scan_jobs
  WHERE status='queued'
  ORDER BY created_at ASC, job_id ASC
  FOR UPDATE SKIP LOCKED LIMIT 1
)
RETURNING job_id::text, tenant_id, COALESCE(schedule_id::text,''), target_id::text,
  status, command, requested_by, output, error, created_at, started_at, finished_at`)
	var j AgentlessScanJob
	err := row.Scan(&j.JobID, &j.TenantID, &j.ScheduleID, &j.TargetID,
		&j.Status, &j.Command, &j.RequestedBy, &j.Output, &j.Error, &j.CreatedAt, &j.StartedAt, &j.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

func (p *Postgres) FinishAgentlessJob(ctx context.Context, jobID, status, output, errMsg string) error {
	_, err := p.pool.Exec(ctx, `UPDATE agentless_scan_jobs
SET status=$2, output=$3, error=$4, finished_at=now()
WHERE job_id::text=$1 AND status='running'`, jobID, status, output, errMsg)
	return err
}

// Ensure json import used even if scanAgentlessSchedule changes.
var _ = json.Marshal
