package store

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// MigrationStalledAfterSeconds is the age (since updated_at) after which an
// in-flight active migration command is flagged as stalled on the command
// status dashboard.
const MigrationStalledAfterSeconds = 900

// MigrationCommandStatusRow is one active migration command surfaced by the
// command status dashboard (in-flight or recent failure).
type MigrationCommandStatusRow struct {
	CommandID        string    `json:"command_id"`
	HostUUID         string    `json:"host_uuid"`
	Hostname         string    `json:"hostname,omitempty"`
	TargetService    string    `json:"target_service"`
	ConfigPath       string    `json:"config_path"`
	MigrationProfile string    `json:"migration_profile,omitempty"`
	State            int32     `json:"state"`
	StateName        string    `json:"state_name"`
	DeliveryStatus   string    `json:"delivery_status"`
	ApprovalStatus   string    `json:"approval_status"`
	ApprovalRequired int       `json:"approval_required"`
	RequestedBy      string    `json:"requested_by,omitempty"`
	ChangeTicket     string    `json:"change_ticket,omitempty"`
	Stalled          bool      `json:"stalled"`
	AgeSeconds       int64     `json:"age_seconds"`
	StateAgeSeconds  int64     `json:"state_age_seconds"`
	IssuedAt         time.Time `json:"issued_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	LastError        string    `json:"last_error,omitempty"`
}

// MigrationCommandDashboard aggregates tenant-scoped migration command state,
// delivery and approval counts plus in-flight/stalled commands and recent
// failures. Dry-run transactions are counted only in Total/DryRun; all state,
// delivery and approval maps describe active (non-dry-run) commands.
type MigrationCommandDashboard struct {
	TenantID            string                      `json:"tenant_id,omitempty"`
	GeneratedAt         time.Time                   `json:"generated_at"`
	StalledAfterSeconds int                         `json:"stalled_after_seconds"`
	Total               int                         `json:"total"`
	Active              int                         `json:"active"`
	DryRun              int                         `json:"dry_run"`
	InFlight            int                         `json:"in_flight"`
	Stalled             int                         `json:"stalled"`
	Failed              int                         `json:"failed"`
	Succeeded           int                         `json:"succeeded"`
	PendingApproval     int                         `json:"pending_approval"`
	StateCounts         map[string]int              `json:"state_counts"`
	DeliveryCounts      map[string]int              `json:"delivery_counts"`
	ApprovalCounts      map[string]int              `json:"approval_counts"`
	InFlightCommands    []MigrationCommandStatusRow `json:"in_flight_commands"`
	RecentFailures      []MigrationCommandStatusRow `json:"recent_failures"`
}

func migrationStateKey(state int32) string {
	switch state {
	case int32(pb.MigrationStatePending):
		return "pending"
	case int32(pb.MigrationStateLocked):
		return "locked"
	case int32(pb.MigrationStateApplying):
		return "applying"
	case int32(pb.MigrationStateValidating):
		return "validating"
	case int32(pb.MigrationStateRollingBack):
		return "rolling_back"
	case int32(pb.MigrationStateSucceeded):
		return "succeeded"
	case int32(pb.MigrationStateFailed):
		return "failed"
	default:
		return "unspecified"
	}
}

func migrationStatusStateName(state int32) string {
	return migrationStateKey(state)
}

func migrationDeliveryKey(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "queued":
		return "queued"
	case "pending_approval", "delivering", "delivered", "rejected":
		return strings.ToLower(strings.TrimSpace(status))
	default:
		return "other"
	}
}

func migrationApprovalKey(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "not_required":
		return "not_required"
	case "pending", "approved", "rejected":
		return strings.ToLower(strings.TrimSpace(status))
	default:
		return "other"
	}
}

func scanMigrationStatusRows(rows pgx.Rows, now, cutoff time.Time) ([]MigrationCommandStatusRow, error) {
	defer rows.Close()
	out := []MigrationCommandStatusRow{}
	for rows.Next() {
		var r MigrationCommandStatusRow
		if err := rows.Scan(
			&r.CommandID, &r.HostUUID, &r.Hostname, &r.TargetService, &r.ConfigPath,
			&r.MigrationProfile, &r.State, &r.DeliveryStatus, &r.ApprovalStatus,
			&r.ApprovalRequired, &r.RequestedBy, &r.ChangeTicket,
			&r.IssuedAt, &r.UpdatedAt, &r.LastError,
		); err != nil {
			return nil, err
		}
		r.StateName = migrationStatusStateName(r.State)
		r.Stalled = r.UpdatedAt.Before(cutoff)
		r.AgeSeconds = int64(now.Sub(r.IssuedAt).Seconds())
		if r.AgeSeconds < 0 {
			r.AgeSeconds = 0
		}
		r.StateAgeSeconds = int64(now.Sub(r.UpdatedAt).Seconds())
		if r.StateAgeSeconds < 0 {
			r.StateAgeSeconds = 0
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetMigrationCommandDashboard returns the tenant-scoped command status
// dashboard. An empty tenantID aggregates fleet-wide.
func (p *Postgres) GetMigrationCommandDashboard(ctx context.Context, tenantID string, now time.Time) (*MigrationCommandDashboard, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	cutoff := now.Add(-time.Duration(MigrationStalledAfterSeconds) * time.Second)
	d := &MigrationCommandDashboard{
		TenantID:            tenantID,
		GeneratedAt:         now,
		StalledAfterSeconds: MigrationStalledAfterSeconds,
		StateCounts: map[string]int{
			"pending": 0, "locked": 0, "applying": 0, "validating": 0,
			"rolling_back": 0, "succeeded": 0, "failed": 0, "unspecified": 0,
		},
		DeliveryCounts: map[string]int{
			"queued": 0, "pending_approval": 0, "delivering": 0,
			"delivered": 0, "rejected": 0, "other": 0,
		},
		ApprovalCounts: map[string]int{
			"not_required": 0, "pending": 0, "approved": 0, "rejected": 0, "other": 0,
		},
		InFlightCommands: []MigrationCommandStatusRow{},
		RecentFailures:   []MigrationCommandStatusRow{},
	}

	// Grouped counters across all transactions; only active (non-dry-run)
	// commands feed state/delivery/approval maps.
	groupWhere := ""
	groupArgs := []any{}
	if tenantID != "" {
		groupWhere = " WHERE a.tenant_id = $1"
		groupArgs = append(groupArgs, tenantID)
	}
	groupRows, err := p.pool.Query(ctx, `SELECT mt.dry_run, mt.state, COALESCE(mt.delivery_status,''), COALESCE(mt.approval_status,''), count(*)
FROM migration_transactions mt LEFT JOIN assets a ON a.host_uuid = mt.host_uuid`+groupWhere+`
GROUP BY 1, 2, 3, 4`, groupArgs...)
	if err != nil {
		return nil, err
	}
	for groupRows.Next() {
		var dryRun bool
		var state int32
		var delivery, approval string
		var count int
		if err := groupRows.Scan(&dryRun, &state, &delivery, &approval, &count); err != nil {
			groupRows.Close()
			return nil, err
		}
		d.Total += count
		if dryRun {
			d.DryRun += count
			continue
		}
		d.Active += count
		d.StateCounts[migrationStateKey(state)] += count
		d.DeliveryCounts[migrationDeliveryKey(delivery)] += count
		d.ApprovalCounts[migrationApprovalKey(approval)] += count
	}
	if err := groupRows.Err(); err != nil {
		groupRows.Close()
		return nil, err
	}
	groupRows.Close()

	d.InFlight = d.StateCounts["pending"] + d.StateCounts["locked"] + d.StateCounts["applying"] +
		d.StateCounts["validating"] + d.StateCounts["rolling_back"]
	d.Failed = d.StateCounts["failed"]
	d.Succeeded = d.StateCounts["succeeded"]
	d.PendingApproval = d.DeliveryCounts["pending_approval"]

	rowSelect := `SELECT mt.command_id, mt.host_uuid, COALESCE(a.hostname,''), mt.target_service, mt.config_path,
       COALESCE(mt.migration_profile,''), mt.state, COALESCE(mt.delivery_status,''),
       COALESCE(mt.approval_status,''), COALESCE(mt.approval_required,0),
       COALESCE(mt.requested_by,''), COALESCE(mt.change_ticket,''),
       mt.issued_at, mt.updated_at, COALESCE(mt.last_error,'')
FROM migration_transactions mt LEFT JOIN assets a ON a.host_uuid = mt.host_uuid`

	// Accurate stalled count (not capped by the in-flight list limit).
	stalledWhere := " WHERE mt.dry_run = false AND mt.state IN (1,2,3,4,5) AND mt.updated_at < $1"
	stalledArgs := []any{cutoff}
	if tenantID != "" {
		stalledWhere = " WHERE mt.dry_run = false AND mt.state IN (1,2,3,4,5) AND a.tenant_id = $1 AND mt.updated_at < $2"
		stalledArgs = []any{tenantID, cutoff}
	}
	if err := p.pool.QueryRow(ctx, `SELECT count(*)
FROM migration_transactions mt LEFT JOIN assets a ON a.host_uuid = mt.host_uuid`+stalledWhere, stalledArgs...).Scan(&d.Stalled); err != nil {
		return nil, err
	}

	// In-flight active commands, oldest-updated first so stalled commands surface.
	inflightWhere := " WHERE mt.dry_run = false AND mt.state IN (1,2,3,4,5)"
	inflightArgs := []any{}
	if tenantID != "" {
		inflightWhere += " AND a.tenant_id = $1"
		inflightArgs = append(inflightArgs, tenantID)
	}
	inflightRows, err := p.pool.Query(ctx, rowSelect+inflightWhere+" ORDER BY mt.updated_at ASC, mt.command_id ASC LIMIT 100", inflightArgs...)
	if err != nil {
		return nil, err
	}
	inflight, err := scanMigrationStatusRows(inflightRows, now, cutoff)
	if err != nil {
		return nil, err
	}
	d.InFlightCommands = inflight

	// Recent active failures (newest first).
	failWhere := " WHERE mt.dry_run = false AND mt.state = 7"
	failArgs := []any{}
	if tenantID != "" {
		failWhere += " AND a.tenant_id = $1"
		failArgs = append(failArgs, tenantID)
	}
	failRows, err := p.pool.Query(ctx, rowSelect+failWhere+" ORDER BY mt.updated_at DESC, mt.command_id ASC LIMIT 20", failArgs...)
	if err != nil {
		return nil, err
	}
	failures, err := scanMigrationStatusRows(failRows, now, cutoff)
	if err != nil {
		return nil, err
	}
	for i := range failures {
		failures[i].Stalled = false
	}
	d.RecentFailures = failures

	return d, nil
}
