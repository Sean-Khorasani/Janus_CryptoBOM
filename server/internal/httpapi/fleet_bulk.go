package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

var fleetBulkActions = map[string]bool{
	"scan-now":         true,
	"scan-pause":       true,
	"scan-resume":      true,
	"scan-cancel":      true,
	"upgrade":          true,
	"rollback-upgrade": true,
	"assign-profile":   true,
}

const maxFleetBulkMembers = 1000

// fleetGroupBulk handles POST /api/fleet/groups/bulk: applies a bulk action to
// every current member of a tenant agent group and persists per-agent items.
func (a *API) fleetGroupBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	var req struct {
		GroupID   string `json:"group_id"`
		Action    string `json:"action"`
		ProfileID string `json:"profile_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	req.GroupID = strings.TrimSpace(req.GroupID)
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	req.ProfileID = strings.TrimSpace(req.ProfileID)
	if req.GroupID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "group_id is required"})
		return
	}
	if !fleetBulkActions[req.Action] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be scan-now, scan-pause, scan-resume, scan-cancel, upgrade, rollback-upgrade or assign-profile"})
		return
	}
	if req.Action == "assign-profile" {
		if req.ProfileID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile_id is required for assign-profile"})
			return
		}
		profiles, err := a.store.GetConfigProfilesForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		found := false
		for _, p := range profiles {
			if p.ProfileID == req.ProfileID {
				found = true
				break
			}
		}
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "profile not found in tenant"})
			return
		}
	} else {
		req.ProfileID = ""
	}
	group, err := a.store.GetAgentGroupForTenant(r.Context(), tenant, req.GroupID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent group not found in tenant"})
			return
		}
		writeError(w, err)
		return
	}
	members, err := a.store.ListAgentGroupMembersForTenant(r.Context(), tenant, group.GroupID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent group not found in tenant"})
			return
		}
		writeError(w, err)
		return
	}
	if len(members) == 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "agent group has no matching agents"})
		return
	}
	if len(members) > maxFleetBulkMembers {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": fmt.Sprintf("agent group has %d matching agents; maximum per bulk operation is %d", len(members), maxFleetBulkMembers),
		})
		return
	}
	op := &store.AgentBulkOperation{
		GroupID: group.GroupID, GroupName: group.Name, Action: req.Action,
		ProfileID: req.ProfileID, Actor: auditActor(r),
	}
	for _, member := range members {
		op.Items = append(op.Items, store.AgentBulkOperationItem{HostUUID: member.HostUUID, Hostname: member.Hostname})
	}
	if err := a.store.CreateAgentBulkOperation(r.Context(), tenant, op); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent group or profile target no longer exists in tenant"})
			return
		}
		writeError(w, err)
		return
	}
	saved, err := a.store.GetAgentBulkOperation(r.Context(), tenant, op.OperationID)
	if err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "FLEET_BULK_OPERATION_CREATE",
		Details: fmt.Sprintf("operation_id=%s group_id=%s group=%s action=%s profile_id=%s items=%d status=%s tenant=%s",
			saved.OperationID, group.GroupID, group.Name, saved.Action, saved.ProfileID, saved.TotalItems, saved.Status, tenant),
	})
	if a.wsHub != nil {
		a.wsHub.BroadcastTenant(tenant, "fleet_bulk_operation", map[string]string{
			"operation_id": saved.OperationID, "group_id": saved.GroupID,
			"action": saved.Action, "status": saved.Status,
		})
	}
	writeJSON(w, http.StatusAccepted, saved)
}

// fleetBulkOperations handles GET /api/fleet/bulk-operations.
func (a *API) fleetBulkOperations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	limit := intParam(r, "limit", 50)
	ops, err := a.store.ListAgentBulkOperations(r.Context(), tenant, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	if ops == nil {
		ops = []store.AgentBulkOperation{}
	}
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(ops)))
	writeJSON(w, http.StatusOK, ops)
}

// fleetBulkOperationByID handles /api/fleet/bulk-operations/{operation_id} and
// /api/fleet/bulk-operations/{operation_id}/rollback.
func (a *API) fleetBulkOperationByID(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/fleet/bulk-operations/"), "/")
	if rest == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "bulk operation not found"})
		return
	}
	parts := strings.Split(rest, "/")
	opID, err := url.PathUnescape(parts[0])
	if err != nil || opID == "" || strings.Contains(opID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "bulk operation not found"})
		return
	}
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		op, err := a.store.GetAgentBulkOperation(r.Context(), tenant, opID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "bulk operation not found"})
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, op)
		return
	}
	if len(parts) != 2 || parts[1] != "rollback" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "bulk operation route not found"})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	op, err := a.store.RollbackAgentBulkOperation(r.Context(), tenant, opID, auditActor(r), time.Now().UTC())
	if err != nil {
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "bulk operation not found"})
		case errors.Is(err, store.ErrBulkOperationNotRollbackable):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "only profile assignment operations can be rolled back"})
		case errors.Is(err, store.ErrBulkOperationAlreadyRolledBack):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "bulk operation already rolled back"})
		default:
			writeError(w, err)
		}
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "FLEET_BULK_OPERATION_ROLLBACK",
		Details: fmt.Sprintf("operation_id=%s group_id=%s action=%s rolled_back=%d failed=%d status=%s tenant=%s",
			op.OperationID, op.GroupID, op.Action, op.RolledBackItems, op.FailedItems, op.Status, tenant),
	})
	writeJSON(w, http.StatusOK, op)
}
