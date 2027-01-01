package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// ErrMigrationCommandAlreadyVoted indicates an approver already voted on a command.
var ErrMigrationCommandAlreadyVoted = errors.New("approver has already voted on this command")

// ErrMigrationCommandSelfApproval indicates the command requester tried to vote.
var ErrMigrationCommandSelfApproval = errors.New("approver must differ from command requester")

// ErrMigrationApprovalNotPending indicates the command is not awaiting m-of-n approval.
var ErrMigrationApprovalNotPending = errors.New("command is not pending approval")

// MigrationApprovalPolicy is a tenant policy requiring m-of-n distinct admin
// approvals before active migration commands become deliverable.
type MigrationApprovalPolicy struct {
	TenantID          string     `json:"tenant_id,omitempty"`
	RequiredApprovals int        `json:"required_approvals"`
	UpdatedBy         string     `json:"updated_by,omitempty"`
	UpdatedAt         *time.Time `json:"updated_at,omitempty"`
}

// MigrationApproval is one recorded vote on a migration command.
type MigrationApproval struct {
	TenantID  string    `json:"tenant_id,omitempty"`
	CommandID string    `json:"command_id"`
	Approver  string    `json:"approver"`
	Decision  string    `json:"decision"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// MigrationCommandApprovalView summarizes a command's approval state and votes.
type MigrationCommandApprovalView struct {
	CommandID        string              `json:"command_id"`
	TenantID         string              `json:"tenant_id,omitempty"`
	HostUUID         string              `json:"host_uuid"`
	TargetService    string              `json:"target_service"`
	ConfigPath       string              `json:"config_path"`
	DryRun           bool                `json:"dry_run"`
	DeliveryStatus   string              `json:"delivery_status"`
	ApprovalStatus   string              `json:"approval_status"`
	ApprovalRequired int                 `json:"approval_required"`
	ApprovalCount    int                 `json:"approval_count"`
	Requester        string              `json:"requester,omitempty"`
	ChangeTicket     string              `json:"change_ticket,omitempty"`
	IssuedAt         time.Time           `json:"issued_at"`
	Approvals        []MigrationApproval `json:"approvals"`
}

func scanMigrationApprovalPolicy(row pgx.Row) (*MigrationApprovalPolicy, error) {
	var p MigrationApprovalPolicy
	var updatedAt time.Time
	if err := row.Scan(&p.TenantID, &p.RequiredApprovals, &p.UpdatedBy, &updatedAt); err != nil {
		return nil, err
	}
	p.UpdatedAt = &updatedAt
	return &p, nil
}

// GetMigrationApprovalPolicy returns a tenant's policy or pgx.ErrNoRows.
func (p *Postgres) GetMigrationApprovalPolicy(ctx context.Context, tenantID string) (*MigrationApprovalPolicy, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT tenant_id, required_approvals, updated_by, updated_at
FROM migration_approval_policies WHERE tenant_id=$1`, tenantID)
	return scanMigrationApprovalPolicy(row)
}

// UpsertMigrationApprovalPolicy creates or updates a tenant approval policy.
func (p *Postgres) UpsertMigrationApprovalPolicy(ctx context.Context, policy *MigrationApprovalPolicy) (*MigrationApprovalPolicy, error) {
	if policy == nil || policy.RequiredApprovals < 1 || policy.RequiredApprovals > 10 {
		return nil, errors.New("required_approvals must be between 1 and 10")
	}
	if policy.TenantID == "" {
		policy.TenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO migration_approval_policies
(tenant_id, required_approvals, updated_by)
VALUES ($1,$2,$3)
ON CONFLICT (tenant_id) DO UPDATE SET
  required_approvals=EXCLUDED.required_approvals,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING tenant_id, required_approvals, updated_by, updated_at`,
		policy.TenantID, policy.RequiredApprovals, policy.UpdatedBy)
	return scanMigrationApprovalPolicy(row)
}

// DeleteMigrationApprovalPolicy removes a tenant policy override (already
// enqueued commands keep their snapshotted approval_required threshold).
func (p *Postgres) DeleteMigrationApprovalPolicy(ctx context.Context, tenantID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM migration_approval_policies WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// InsertMigrationCommandWithApproval inserts a migration command. When
// requiredApprovals > 0 and cmd.DryRun is false, the command is held with
// delivery_status='pending_approval' and approval_status='pending' until m-of-n
// approval. Otherwise it is immediately deliverable ('queued') and returns
// "queued". Duplicate command IDs are a no-op returning existing delivery status.
func (p *Postgres) InsertMigrationCommandWithApproval(ctx context.Context, cmd *pb.MigrationCommand, tenantID string, requiredApprovals int, requestedBy, changeTicket string) (string, error) {
	if cmd == nil {
		return "", errors.New("nil migration command")
	}
	if tenantID == "" {
		tenantID = "default"
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		return "", err
	}
	approvalStatus := ""
	deliveryStatus := "queued"
	approvalRequired := 0
	if requiredApprovals > 0 && !cmd.DryRun {
		if requiredApprovals > 10 {
			requiredApprovals = 10
		}
		approvalStatus = "pending"
		approvalRequired = requiredApprovals
		deliveryStatus = "pending_approval"
	}
	tag, err := p.pool.Exec(ctx, `
INSERT INTO migration_transactions (
  command_id, host_uuid, target_service, migration_profile, target_kem,
  target_signature, config_path, state, dry_run, issued_at, updated_at,
  command_payload, delivery_status, approval_status, approval_required, requested_by, change_ticket
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, to_timestamp($10), now(), $11::jsonb, $12, $13, $14, $15, $16)
ON CONFLICT (command_id) DO NOTHING`,
		cmd.CommandId,
		cmd.HostUuid,
		cmd.TargetService,
		cmd.MigrationProfile,
		cmd.TargetKem,
		cmd.TargetSignature,
		cmd.ConfigPath,
		pb.MigrationStatePending,
		cmd.DryRun,
		cmd.IssuedAtUnix,
		string(raw),
		deliveryStatus,
		approvalStatus,
		approvalRequired,
		requestedBy,
		changeTicket,
	)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 0 {
		var existingDelivery string
		if err := p.pool.QueryRow(ctx, `SELECT delivery_status FROM migration_transactions WHERE command_id=$1`, cmd.CommandId).Scan(&existingDelivery); err != nil {
			return deliveryStatus, nil
		}
		return existingDelivery, nil
	}
	return deliveryStatus, nil
}

func (p *Postgres) loadMigrationApprovalVotes(ctx context.Context, commandID string) ([]MigrationApproval, error) {
	rows, err := p.pool.Query(ctx, `SELECT tenant_id, command_id, approver, decision, note, created_at
FROM migration_approvals WHERE command_id=$1 ORDER BY created_at ASC, approver ASC`, commandID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MigrationApproval{}
	for rows.Next() {
		var a MigrationApproval
		if err := rows.Scan(&a.TenantID, &a.CommandID, &a.Approver, &a.Decision, &a.Note, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetMigrationCommandApproval returns a tenant-scoped command approval view.
func (p *Postgres) GetMigrationCommandApproval(ctx context.Context, tenantID, commandID string) (*MigrationCommandApprovalView, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var v MigrationCommandApprovalView
	err := p.pool.QueryRow(ctx, `SELECT mt.command_id, a.tenant_id, mt.host_uuid, mt.target_service, mt.config_path,
       mt.dry_run, mt.delivery_status, COALESCE(mt.approval_status,''), COALESCE(mt.approval_required,0),
       COALESCE(mt.requested_by,''), COALESCE(mt.change_ticket,''), mt.issued_at
FROM migration_transactions mt JOIN assets a ON a.host_uuid=mt.host_uuid
WHERE mt.command_id=$1 AND a.tenant_id=$2`, commandID, tenantID).Scan(
		&v.CommandID, &v.TenantID, &v.HostUUID, &v.TargetService, &v.ConfigPath,
		&v.DryRun, &v.DeliveryStatus, &v.ApprovalStatus, &v.ApprovalRequired, &v.Requester, &v.ChangeTicket, &v.IssuedAt)
	if err != nil {
		return nil, err
	}
	votes, err := p.loadMigrationApprovalVotes(ctx, commandID)
	if err != nil {
		return nil, err
	}
	v.Approvals = votes
	v.ApprovalCount = len(votes)
	return &v, nil
}

// ListMigrationCommandApprovals lists tenant policy-gated commands for the
// requested status filter: pending (default), approved, rejected or all.
func (p *Postgres) ListMigrationCommandApprovals(ctx context.Context, tenantID, statusFilter string) ([]MigrationCommandApprovalView, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	switch statusFilter {
	case "", "pending":
		statusFilter = "pending"
	case "approved", "rejected", "all":
	default:
		return nil, fmt.Errorf("invalid status filter %q", statusFilter)
	}
	query := `SELECT mt.command_id FROM migration_transactions mt
JOIN assets a ON a.host_uuid=mt.host_uuid
WHERE a.tenant_id=$1 AND mt.approval_required > 0`
	args := []any{tenantID}
	if statusFilter != "all" {
		query += ` AND mt.approval_status=$2`
		args = append(args, statusFilter)
	}
	query += ` ORDER BY mt.issued_at DESC, mt.command_id ASC LIMIT 200`
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]MigrationCommandApprovalView, 0, len(ids))
	for _, id := range ids {
		v, err := p.GetMigrationCommandApproval(ctx, tenantID, id)
		if err != nil {
			continue
		}
		out = append(out, *v)
	}
	return out, nil
}

// DecideMigrationCommandApproval records one admin vote on a pending command
// and applies the transition atomically. Approvals release the command into
// delivery_status='queued' once approval_required distinct approvals exist;
// a rejection immediately marks delivery_status='rejected' (never deliverable).
func (p *Postgres) DecideMigrationCommandApproval(ctx context.Context, tenantID, commandID, decision, actor, note string, decidedAt time.Time) (*MigrationCommandApprovalView, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if decision != "approve" && decision != "reject" {
		return nil, errors.New("decision must be approve or reject")
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var approvalStatus, requester string
	approvalRequired := 0
	err = tx.QueryRow(ctx, `SELECT COALESCE(mt.approval_status,''), COALESCE(mt.approval_required,0), COALESCE(mt.requested_by,'')
FROM migration_transactions mt JOIN assets a ON a.host_uuid=mt.host_uuid
WHERE mt.command_id=$1 AND a.tenant_id=$2
FOR UPDATE OF mt`, commandID, tenantID).Scan(&approvalStatus, &approvalRequired, &requester)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, pgx.ErrNoRows
		}
		return nil, err
	}
	if approvalStatus != "pending" || approvalRequired <= 0 {
		return nil, ErrMigrationApprovalNotPending
	}
	if requester != "" && requester == actor {
		return nil, ErrMigrationCommandSelfApproval
	}
	tag, err := tx.Exec(ctx, `INSERT INTO migration_approvals
(tenant_id, command_id, approver, decision, note, created_at)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (command_id, approver) DO NOTHING`,
		tenantID, commandID, actor, decision, note, decidedAt)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrMigrationCommandAlreadyVoted
	}
	if decision == "reject" {
		if _, err := tx.Exec(ctx, `UPDATE migration_transactions SET
 approval_status='rejected', delivery_status='rejected', updated_at=now()
WHERE command_id=$1`, commandID); err != nil {
			return nil, err
		}
	} else {
		var approveCount int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM migration_approvals
WHERE command_id=$1 AND decision='approve'`, commandID).Scan(&approveCount); err != nil {
			return nil, err
		}
		if approveCount >= approvalRequired {
			if _, err := tx.Exec(ctx, `UPDATE migration_transactions SET
 approval_status='approved', delivery_status='queued', updated_at=now()
WHERE command_id=$1`, commandID); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return p.GetMigrationCommandApproval(ctx, tenantID, commandID)
}
