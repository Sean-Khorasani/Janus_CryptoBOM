package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

const maxMigrationApprovalNote = 500

type migrationApprovalPolicyView struct {
	RequiredApprovals int        `json:"required_approvals"`
	Configured        bool       `json:"configured"`
	UpdatedBy         string     `json:"updated_by,omitempty"`
	UpdatedAt         *time.Time `json:"updated_at,omitempty"`
}

func migrationApprovalPolicyViewFor(p *store.MigrationApprovalPolicy) migrationApprovalPolicyView {
	if p == nil || p.RequiredApprovals <= 0 {
		return migrationApprovalPolicyView{RequiredApprovals: 0, Configured: false}
	}
	return migrationApprovalPolicyView{
		RequiredApprovals: p.RequiredApprovals, Configured: true,
		UpdatedBy: p.UpdatedBy, UpdatedAt: p.UpdatedAt,
	}
}

func (a *API) lookupMigrationApprovalRequirement(ctx context.Context, tenant string) (int, error) {
	p, err := a.store.GetMigrationApprovalPolicy(ctx, tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	if p == nil || p.RequiredApprovals <= 0 {
		return 0, nil
	}
	if p.RequiredApprovals > 10 {
		return 10, nil
	}
	return p.RequiredApprovals, nil
}

// insertMigrationCommandForTenant persists a command with policy-aware
// approval hold semantics via the store's atomic approval-aware insert.
func (a *API) insertMigrationCommandForTenant(ctx context.Context, cmd *pb.MigrationCommand, tenant string, requiredApprovals int, requestedBy, changeTicket string) (deliveryStatus, approvalStatus string, err error) {
	deliveryStatus, err = a.store.InsertMigrationCommandWithApproval(ctx, cmd, tenant, requiredApprovals, requestedBy, changeTicket)
	if err != nil {
		return "", "", err
	}
	held := requiredApprovals > 0 && cmd != nil && !cmd.DryRun
	if held && deliveryStatus == "pending_approval" {
		return deliveryStatus, "pending", nil
	}
	if held {
		return deliveryStatus, "approved", nil
	}
	return deliveryStatus, "not_required", nil
}

// migrationApprovalPolicy handles GET/PUT/DELETE /api/migrations/approval-policy.
func (a *API) migrationApprovalPolicy(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		p, err := a.store.GetMigrationApprovalPolicy(r.Context(), tenant)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		if errors.Is(err, pgx.ErrNoRows) {
			p = nil
		}
		writeJSON(w, http.StatusOK, migrationApprovalPolicyViewFor(p))
	case http.MethodPut:
		if !requireAdminRole(w, r) {
			return
		}
		var req struct {
			RequiredApprovals int `json:"required_approvals"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if req.RequiredApprovals < 1 || req.RequiredApprovals > 10 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "required_approvals must be between 1 and 10"})
			return
		}
		saved, err := a.store.UpsertMigrationApprovalPolicy(r.Context(), &store.MigrationApprovalPolicy{
			TenantID: tenant, RequiredApprovals: req.RequiredApprovals, UpdatedBy: actor,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "MIGRATION_APPROVAL_POLICY_UPDATE",
			Details: fmt.Sprintf("tenant=%s required_approvals=%d", tenant, saved.RequiredApprovals),
		})
		writeJSON(w, http.StatusOK, migrationApprovalPolicyViewFor(saved))
	case http.MethodDelete:
		if !requireAdminRole(w, r) {
			return
		}
		deleted, err := a.store.DeleteMigrationApprovalPolicy(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "migration approval policy not configured"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "MIGRATION_APPROVAL_POLICY_DELETE",
			Details: fmt.Sprintf("tenant=%s", tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "tenant_id": tenant})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// migrationApprovalsList handles GET /api/migrations/approvals?status=pending|approved|rejected|all.
func (a *API) migrationApprovalsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	statusFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	switch statusFilter {
	case "", "pending":
		statusFilter = "pending"
	case "approved", "rejected", "all":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be pending, approved, rejected or all"})
		return
	}
	items, err := a.store.ListMigrationCommandApprovals(r.Context(), tenant, statusFilter)
	if err != nil {
		writeError(w, err)
		return
	}
	if items == nil {
		items = []store.MigrationCommandApprovalView{}
	}
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(items)))
	writeJSON(w, http.StatusOK, items)
}

// migrationApprovalDecision handles POST /api/migrations/approvals/{command_id}
// with {decision: approve|reject, note?} (admin-only, distinct from requester
// and previous voters).
func (a *API) migrationApprovalDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireAdminRole(w, r) {
		return
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/migrations/approvals/")
	commandID, err := url.PathUnescape(strings.TrimSuffix(rawID, "/"))
	if err != nil || strings.TrimSpace(commandID) == "" || strings.Contains(commandID, "/") || len(commandID) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "command not found"})
		return
	}
	var req struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision != "approve" && decision != "reject" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "decision must be approve or reject"})
		return
	}
	note := strings.TrimSpace(req.Note)
	if !validRiskText(note, maxMigrationApprovalNote, true, true) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note must be at most 500 characters"})
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	actor := auditActor(r)
	updated, err := a.store.DecideMigrationCommandApproval(r.Context(), tenant, commandID, decision, actor, note, time.Now().UTC())
	if err != nil {
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "command not found in caller tenant"})
		case errors.Is(err, store.ErrMigrationCommandAlreadyVoted):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "approver has already voted on this command"})
		case errors.Is(err, store.ErrMigrationCommandSelfApproval):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "approver must differ from command requester"})
		case errors.Is(err, store.ErrMigrationApprovalNotPending):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "command is not pending approval"})
		default:
			writeError(w, err)
		}
		return
	}
	action := "MIGRATION_REJECT"
	if decision == "approve" {
		action = "MIGRATION_APPROVE"
	}
	a.insertAudit(r, &store.AuditLog{
		Action: action,
		Details: fmt.Sprintf("command_id=%s decision=%s approval_status=%s delivery_status=%s approval_count=%d approval_required=%d",
			updated.CommandID, decision, updated.ApprovalStatus, updated.DeliveryStatus, updated.ApprovalCount, updated.ApprovalRequired),
	})
	writeJSON(w, http.StatusOK, updated)
}
