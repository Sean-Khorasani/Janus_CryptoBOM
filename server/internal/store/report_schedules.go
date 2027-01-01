package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const reportScheduleColumns = `schedule_id::text, tenant_id, name, format, interval_hours, COALESCE(delivery_channel,'webhook'), webhook_url, COALESCE(route_id,''), COALESCE(email_to,''), secret_token, enabled, next_run_at, last_run_at, last_status, last_error, created_by, created_at, updated_at`

const reportScheduleColumnsPrefixed = `s.schedule_id::text, s.tenant_id, s.name, s.format, s.interval_hours, COALESCE(s.delivery_channel,'webhook'), s.webhook_url, COALESCE(s.route_id,''), COALESCE(s.email_to,''), s.secret_token, s.enabled, s.next_run_at, s.last_run_at, s.last_status, s.last_error, s.created_by, s.created_at, s.updated_at`

func scanReportSchedule(row pgx.Row) (*ReportSchedule, error) {
	var s ReportSchedule
	if err := row.Scan(&s.ScheduleID, &s.TenantID, &s.Name, &s.Format, &s.IntervalHours,
		&s.DeliveryChannel, &s.WebhookURL, &s.RouteID, &s.EmailTo,
		&s.SecretToken, &s.Enabled, &s.NextRunAt, &s.LastRunAt,
		&s.LastStatus, &s.LastError, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return nil, err
	}
	if s.DeliveryChannel == "" {
		s.DeliveryChannel = "webhook"
	}
	s.HasSecret = s.SecretToken != ""
	return &s, nil
}

// ListReportSchedules returns tenant-scoped scheduled reports newest first.
func (p *Postgres) ListReportSchedules(ctx context.Context, tenantID string) ([]ReportSchedule, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+reportScheduleColumns+`
FROM report_schedules WHERE tenant_id=$1 ORDER BY created_at DESC, schedule_id::text ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportSchedule
	for rows.Next() {
		s, err := scanReportSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}

// GetReportSchedule returns one tenant-scoped schedule (pgx.ErrNoRows if absent).
func (p *Postgres) GetReportSchedule(ctx context.Context, tenantID, scheduleID string) (*ReportSchedule, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+reportScheduleColumns+`
FROM report_schedules WHERE tenant_id=$1 AND schedule_id::text=$2`, tenantID, scheduleID)
	return scanReportSchedule(row)
}

// CreateReportSchedule inserts a tenant-scoped scheduled report.
func (p *Postgres) CreateReportSchedule(ctx context.Context, s *ReportSchedule) (*ReportSchedule, error) {
	if s == nil {
		return nil, errors.New("nil report schedule")
	}
	if s.ScheduleID == "" {
		s.ScheduleID = uuid.NewString()
	}
	if s.TenantID == "" {
		s.TenantID = "default"
	}
	if s.IntervalHours <= 0 {
		s.IntervalHours = 24
	}
	if s.NextRunAt.IsZero() {
		s.NextRunAt = time.Now().UTC().Add(time.Duration(s.IntervalHours) * time.Hour)
	}
	channel := s.DeliveryChannel
	if channel == "" {
		channel = "webhook"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO report_schedules
(schedule_id, tenant_id, name, format, interval_hours, delivery_channel, webhook_url, route_id, email_to, secret_token, enabled, next_run_at, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
RETURNING `+reportScheduleColumns,
		s.ScheduleID, s.TenantID, s.Name, s.Format, s.IntervalHours, channel, s.WebhookURL, s.RouteID, s.EmailTo,
		s.SecretToken, s.Enabled, s.NextRunAt, s.CreatedBy)
	return scanReportSchedule(row)
}

// UpdateReportSchedule updates a tenant-scoped schedule; a blank SecretToken
// preserves the stored secret. Changing interval or enabling reschedules the
// next run from now.
func (p *Postgres) UpdateReportSchedule(ctx context.Context, s *ReportSchedule) (*ReportSchedule, error) {
	if s == nil {
		return nil, errors.New("nil report schedule")
	}
	if s.TenantID == "" {
		s.TenantID = "default"
	}
	if s.IntervalHours <= 0 {
		s.IntervalHours = 24
	}
	channel := s.DeliveryChannel
	if channel == "" {
		channel = "webhook"
	}
	row := p.pool.QueryRow(ctx, `UPDATE report_schedules SET
  name=$3,
  format=$4,
  interval_hours=$5,
  delivery_channel=$6,
  webhook_url=$7,
  route_id=$8,
  email_to=$9,
  secret_token = CASE WHEN $10 <> '' THEN $10 ELSE secret_token END,
  enabled=$11,
  next_run_at = CASE
    WHEN NOT $11 THEN next_run_at
    WHEN interval_hours <> $5 OR enabled <> $11
      THEN now() + make_interval(hours => $5)
    ELSE next_run_at
  END,
  updated_at=now()
WHERE tenant_id=$1 AND schedule_id::text=$2
RETURNING `+reportScheduleColumns,
		s.TenantID, s.ScheduleID, s.Name, s.Format, s.IntervalHours, channel, s.WebhookURL, s.RouteID, s.EmailTo,
		s.SecretToken, s.Enabled)
	return scanReportSchedule(row)
}

// DeleteReportSchedule removes a tenant-scoped schedule; false when not found.
func (p *Postgres) DeleteReportSchedule(ctx context.Context, tenantID, scheduleID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM report_schedules WHERE tenant_id=$1 AND schedule_id::text=$2`, tenantID, scheduleID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ClaimDueReportSchedules atomically claims up to limit due schedules across
// replicas (FOR UPDATE SKIP LOCKED) and advances next_run_at by interval_hours.
func (p *Postgres) ClaimDueReportSchedules(ctx context.Context, limit int) ([]ReportSchedule, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := p.pool.Query(ctx, `WITH due AS (
  SELECT schedule_id FROM report_schedules
  WHERE enabled AND next_run_at <= now()
  ORDER BY next_run_at
  FOR UPDATE SKIP LOCKED
  LIMIT $1
)
UPDATE report_schedules s
SET next_run_at = now() + make_interval(hours => s.interval_hours),
    updated_at = now()
FROM due
WHERE s.schedule_id = due.schedule_id
RETURNING `+reportScheduleColumnsPrefixed, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportSchedule
	for rows.Next() {
		var s ReportSchedule
		if err := rows.Scan(&s.ScheduleID, &s.TenantID, &s.Name, &s.Format, &s.IntervalHours,
			&s.DeliveryChannel, &s.WebhookURL, &s.RouteID, &s.EmailTo,
			&s.SecretToken, &s.Enabled, &s.NextRunAt, &s.LastRunAt,
			&s.LastStatus, &s.LastError, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		if s.DeliveryChannel == "" {
			s.DeliveryChannel = "webhook"
		}
		s.HasSecret = s.SecretToken != ""
		out = append(out, s)
	}
	return out, rows.Err()
}

// RecordReportScheduleResult stores the last delivery outcome for a schedule.
func (p *Postgres) RecordReportScheduleResult(ctx context.Context, tenantID, scheduleID, status, lastError string, ranAt time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if len(lastError) > 500 {
		lastError = lastError[:500]
	}
	_, err := p.pool.Exec(ctx, `UPDATE report_schedules
SET last_run_at=$3, last_status=$4, last_error=$5, updated_at=now()
WHERE tenant_id=$1 AND schedule_id::text=$2`, tenantID, scheduleID, ranAt, status, lastError)
	return err
}
