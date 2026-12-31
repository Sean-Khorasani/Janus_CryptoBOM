package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/store"
)

// complianceExceptions handles GET (list) and POST (request) on
// /api/compliance/exceptions. A request is recorded as pending (separation of
// duties), then an admin approves or rejects it via
// /api/compliance/exceptions/{id}/approve|reject. Only active, unexpired
// exceptions suppress compliance failures; writes are role-gated and audited.
func (a *API) complianceExceptions(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListComplianceExceptionsTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.ComplianceException{}
		}
		now := time.Now()
		for i := range list {
			if list[i].Status == "active" && list[i].ExpiresAt != nil && !list[i].ExpiresAt.After(now) {
				list[i].Status = "expired"
			}
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var req struct {
			RuleID   string `json:"rule_id"`
			AssetRef string `json:"asset_ref"`
			Reason   string `json:"reason"`
			TTLHours int    `json:"ttl_hours"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if strings.TrimSpace(req.RuleID) == "" || strings.TrimSpace(req.Reason) == "" {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "rule_id and reason are required"})
			return
		}
		if req.TTLHours < 0 || req.TTLHours > 24*365*5 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl_hours must be between 0 (no expiry) and 43800"})
			return
		}
		username, _ := r.Context().Value(UserContextKey).(string)
		if username == "" {
			username = "operator"
		}
		exc := &store.ComplianceException{
			ExceptionID: uuid.NewString(),
			TenantID:    tenant,
			RuleID:      strings.TrimSpace(req.RuleID),
			AssetRef:    strings.TrimSpace(req.AssetRef),
			Reason:      strings.TrimSpace(req.Reason),
			RequestedBy: username,
			Status:      "pending",
		}
		if req.TTLHours > 0 {
			exp := time.Now().Add(time.Duration(req.TTLHours) * time.Hour)
			exc.ExpiresAt = &exp
		}
		if err := a.store.CreateComplianceException(r.Context(), exc); err != nil {
			writeError(w, err)
			return
		}
		_ = a.store.InsertAuditLog(r.Context(), &store.AuditLog{
			Username: username,
			Action:   "COMPLIANCE_EXCEPTION_REQUEST",
			Details:  "exception_id=" + exc.ExceptionID + " rule_id=" + exc.RuleID + " asset_ref=" + exc.AssetRef + " tenant=" + tenant,
		})
		writeJSON(w, http.StatusCreated, exc)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// complianceExceptionByID handles:
//   - GET    /api/compliance/exceptions/{id}          read one tenant exception
//   - POST   /api/compliance/exceptions/{id}/approve  admin approval (not the requester)
//   - POST   /api/compliance/exceptions/{id}/reject   admin rejection (not the requester)
//   - DELETE /api/compliance/exceptions/{id}          revoke (operator/admin)
func (a *API) complianceExceptionByID(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/compliance/exceptions/"), "/")
	if rest == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "exception_id is required"})
		return
	}
	parts := strings.Split(rest, "/")
	id := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	if action == "approve" || action == "reject" {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		a.decideComplianceException(w, r, tenant, id, action == "approve")
		return
	}
	if action != "" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		exc, err := a.store.GetComplianceException(r.Context(), tenant, id)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "compliance exception not found"})
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, exc)
	case http.MethodDelete:
		if err := a.store.RevokeComplianceExceptionTenant(r.Context(), id, tenant); err != nil {
			writeError(w, err)
			return
		}
		username, _ := r.Context().Value(UserContextKey).(string)
		if username == "" {
			username = "operator"
		}
		_ = a.store.InsertAuditLog(r.Context(), &store.AuditLog{
			Username: username,
			Action:   "COMPLIANCE_EXCEPTION_REVOKE",
			Details:  "exception_id=" + id + " tenant=" + tenant,
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "exception_id": id})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *API) decideComplianceException(w http.ResponseWriter, r *http.Request, tenant, id string, approve bool) {
	role, _ := r.Context().Value(RoleContextKey).(string)
	if role != "admin" {
		metrics.ObserveAuthFailure("forbidden")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required to approve or reject exceptions"})
		return
	}
	exc, err := a.store.GetComplianceException(r.Context(), tenant, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "compliance exception not found"})
			return
		}
		writeError(w, err)
		return
	}
	username, _ := r.Context().Value(UserContextKey).(string)
	if exc.RequestedBy != "" && username != "" && exc.RequestedBy == username {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "the requester cannot approve or reject their own exception"})
		return
	}
	if exc.Status != "pending" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "exception is not pending (status=" + exc.Status + ")"})
		return
	}
	if approve {
		err = a.store.ApproveComplianceException(r.Context(), id, username, tenant)
	} else {
		err = a.store.RejectComplianceException(r.Context(), id, username, tenant)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "exception is no longer pending"})
			return
		}
		writeError(w, err)
		return
	}
	action := "COMPLIANCE_EXCEPTION_REJECT"
	status := "rejected"
	if approve {
		action = "COMPLIANCE_EXCEPTION_APPROVE"
		status = "active"
	}
	_ = a.store.InsertAuditLog(r.Context(), &store.AuditLog{
		Username: username,
		Action:   action,
		Details:  "exception_id=" + id + " tenant=" + tenant + " requested_by=" + exc.RequestedBy,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": status, "exception_id": id, "approved_by": username})
}
