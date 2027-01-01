package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type caseApprovalPolicyView struct {
	RequiredApprovals int        `json:"required_approvals"`
	Configured        bool       `json:"configured"`
	UpdatedBy         string     `json:"updated_by,omitempty"`
	UpdatedAt         *time.Time `json:"updated_at,omitempty"`
}

func caseApprovalPolicyViewFor(stored *store.CaseApprovalPolicy) caseApprovalPolicyView {
	if stored == nil {
		return caseApprovalPolicyView{RequiredApprovals: 1, Configured: false}
	}
	return caseApprovalPolicyView{
		RequiredApprovals: stored.RequiredApprovals,
		Configured:        true,
		UpdatedBy:         stored.UpdatedBy,
		UpdatedAt:         stored.UpdatedAt,
	}
}

// caseApprovalPolicy handles GET/PUT/DELETE /api/cases/approval-policy: a
// tenant-wide approval-chain policy requiring 1-5 distinct admin approvals
// before an approved pending_approval case resolves.
func (a *API) caseApprovalPolicy(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		stored, err := a.store.GetCaseApprovalPolicy(r.Context(), tenant)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		if errors.Is(err, pgx.ErrNoRows) {
			stored = nil
		}
		writeJSON(w, http.StatusOK, caseApprovalPolicyViewFor(stored))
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
		if req.RequiredApprovals < 1 || req.RequiredApprovals > 5 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "required_approvals must be between 1 and 5"})
			return
		}
		saved, err := a.store.UpsertCaseApprovalPolicy(r.Context(), &store.CaseApprovalPolicy{
			TenantID: tenant, RequiredApprovals: req.RequiredApprovals, UpdatedBy: actor,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "CASE_APPROVAL_POLICY_UPDATE",
			Details: fmt.Sprintf("required_approvals=%d tenant=%s", saved.RequiredApprovals, tenant),
		})
		writeJSON(w, http.StatusOK, caseApprovalPolicyViewFor(saved))
	case http.MethodDelete:
		if !requireAdminRole(w, r) {
			return
		}
		deleted, err := a.store.DeleteCaseApprovalPolicy(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case approval policy not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "CASE_APPROVAL_POLICY_DELETE",
			Details: fmt.Sprintf("tenant=%s", tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "tenant_id": tenant})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
