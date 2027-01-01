package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

const maxPendingPolicyProposals = 50

type policyProposalRequest struct {
	Profile policy.Profile `json:"profile"`
	Note    string         `json:"note"`
	Action  string         `json:"action"`
}

type policyProposalView struct {
	ProposalID   string         `json:"proposal_id"`
	Version      string         `json:"version"`
	Action       string         `json:"action"`
	Profile      policy.Profile `json:"profile"`
	Note         string         `json:"note,omitempty"`
	Status       string         `json:"status"`
	RequestedBy  string         `json:"requested_by"`
	RequestedAt  time.Time      `json:"requested_at"`
	DecidedBy    string         `json:"decided_by,omitempty"`
	DecidedAt    *time.Time     `json:"decided_at,omitempty"`
	DecisionNote string         `json:"decision_note,omitempty"`
}

func policyProposalViewFor(p store.TenantPolicyProposal) policyProposalView {
	var profile policy.Profile
	_ = json.Unmarshal([]byte(p.ProfileJSON), &profile)
	return policyProposalView{
		ProposalID: p.ProposalID, Version: p.Version, Action: p.Action, Profile: profile,
		Note: p.Note, Status: p.Status, RequestedBy: p.RequestedBy, RequestedAt: p.RequestedAt,
		DecidedBy: p.DecidedBy, DecidedAt: p.DecidedAt, DecisionNote: p.DecisionNote,
	}
}

// policyProposals handles GET/POST /api/policies/{version}/proposals.
func (a *API) policyProposals(w http.ResponseWriter, r *http.Request, version string) {
	tenant := TenantFromContext(r.Context())
	switch r.Method {
	case http.MethodGet:
		status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
		switch status {
		case "", "all":
			status = ""
		case "pending", "approved", "rejected":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be pending, approved, rejected or all"})
			return
		}
		items, err := a.store.ListTenantPolicyProposals(r.Context(), tenant, version, status)
		if err != nil {
			writeError(w, err)
			return
		}
		views := make([]policyProposalView, 0, len(items))
		for _, item := range items {
			views = append(views, policyProposalViewFor(item))
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(views)))
		writeJSON(w, http.StatusOK, map[string]any{"version": version, "proposals": views})
	case http.MethodPost:
		var req policyProposalRequest
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if req.Profile.Version != "" && req.Profile.Version != version {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile version must match path version"})
			return
		}
		req.Profile.Version = version
		req.Action = strings.ToLower(strings.TrimSpace(req.Action))
		if req.Action == "" {
			req.Action = "update"
		}
		if req.Action != "update" && req.Action != "import" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be update or import"})
			return
		}
		req.Note = strings.TrimSpace(req.Note)
		if utf8.RuneCountInString(req.Note) > 256 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note must be at most 256 characters"})
			return
		}
		profileJSON, err := json.Marshal(req.Profile)
		if err != nil {
			writeError(w, err)
			return
		}
		pending, err := a.store.ListTenantPolicyProposals(r.Context(), tenant, version, "pending")
		if err != nil {
			writeError(w, err)
			return
		}
		if len(pending) >= maxPendingPolicyProposals {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "pending policy proposal limit reached (50)"})
			return
		}
		actor := auditActor(r)
		created, err := a.store.CreateTenantPolicyProposal(r.Context(), &store.TenantPolicyProposal{
			TenantID: tenant, Version: version, Action: req.Action,
			ProfileJSON: string(profileJSON), Note: req.Note, RequestedBy: actor,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "POLICY_PROPOSAL_CREATE",
			Details: fmt.Sprintf("proposal_id=%s version=%s action=%s requested_by=%s", created.ProposalID, version, req.Action, actor),
		})
		writeJSON(w, http.StatusCreated, policyProposalViewFor(*created))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// policyProposalDecision handles POST /api/policies/{version}/proposals/{id}/approve|reject.
func (a *API) policyProposalDecision(w http.ResponseWriter, r *http.Request, version, proposalID, action string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if role, _ := r.Context().Value(RoleContextKey).(string); role != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "approving or rejecting policy proposals requires admin role"})
		return
	}
	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	proposal, err := a.store.GetTenantPolicyProposal(r.Context(), tenant, version, proposalID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy proposal not found"})
			return
		}
		writeError(w, err)
		return
	}
	if proposal.Status != "pending" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "policy proposal already decided"})
		return
	}
	if proposal.RequestedBy == actor {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "requester cannot approve or reject their own policy proposal"})
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
	}
	req.Note = strings.TrimSpace(req.Note)
	if utf8.RuneCountInString(req.Note) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note must be at most 256 characters"})
		return
	}
	decision := "reject"
	auditAction := "POLICY_PROPOSAL_REJECT"
	if action == "approve" {
		decision = "approve"
		auditAction = "POLICY_PROPOSAL_APPROVE"
	}
	decided, err := a.store.DecideTenantPolicyProposal(r.Context(), tenant, version, proposalID, decision, actor, req.Note)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy proposal not found"})
			return
		}
		if errors.Is(err, store.ErrPolicyProposalDecided) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "policy proposal already decided"})
			return
		}
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Action:  auditAction,
		Details: fmt.Sprintf("proposal_id=%s version=%s requested_by=%s decided_by=%s", proposalID, version, proposal.RequestedBy, actor),
	})
	if decision == "approve" && a.wsHub != nil {
		a.wsHub.BroadcastTenant(tenant, "policy_switched", map[string]string{"version": version, "action": "approved"})
	}
	writeJSON(w, http.StatusOK, policyProposalViewFor(*decided))
}
