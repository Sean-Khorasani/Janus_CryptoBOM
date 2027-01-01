package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/janus-cbom/janus/server/internal/store"
)

const socCaseBulkMax = 100

type socCaseBulkRequest struct {
	CaseIDs  []string `json:"case_ids"`
	Status   *string  `json:"status"`
	Priority *string  `json:"priority"`
	Queue    *string  `json:"queue"`
	Assignee *string  `json:"assignee"`
}

// normalizeSOCBulkCaseIDs dedupes and validates case IDs for a bulk case
// update. Returns the unique IDs and a validation message (empty when valid).
func normalizeSOCBulkCaseIDs(raw []string) ([]string, string) {
	if len(raw) == 0 {
		return nil, "case_ids is required"
	}
	if len(raw) > socCaseBulkMax {
		return nil, fmt.Sprintf("case_ids must contain at most %d IDs", socCaseBulkMax)
	}
	seen := make(map[string]bool, len(raw))
	ids := make([]string, 0, len(raw))
	for _, entry := range raw {
		id := strings.TrimSpace(entry)
		if !validRiskText(id, 128, false, false) {
			return nil, "case_ids must contain non-empty IDs of at most 128 characters"
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, ""
}

// socCasesBulkUpdate handles POST /api/cases/bulk-update: applies optional
// status, priority, queue and/or assignee changes to up to 100 caller-tenant
// cases atomically (operator/admin; department-scoped sessions must have every
// case in scope; cross-tenant/unknown IDs return 404 and change nothing).
func (a *API) socCasesBulkUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	var req socCaseBulkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}

	patch := store.SOCCaseBulkPatch{}
	fields := make([]string, 0, 4)
	if req.Status != nil {
		v := strings.TrimSpace(*req.Status)
		if !socCaseStatuses[v] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be one of new, triaged, in_progress, pending_approval, resolved, closed"})
			return
		}
		patch.Status = &v
		fields = append(fields, "status="+v)
	}
	if req.Priority != nil {
		v := strings.TrimSpace(*req.Priority)
		if !socCasePriorities[v] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "priority must be one of low, medium, high, critical"})
			return
		}
		patch.Priority = &v
		fields = append(fields, "priority="+v)
	}
	if req.Queue != nil {
		v := strings.TrimSpace(*req.Queue)
		if !validRiskText(v, 64, false, false) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "queue must be 1-64 characters without control characters"})
			return
		}
		patch.Queue = &v
		fields = append(fields, "queue="+v)
	}
	if req.Assignee != nil {
		v := strings.TrimSpace(*req.Assignee)
		if !validRiskText(v, 120, true, false) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "assignee must be at most 120 characters"})
			return
		}
		patch.Assignee = &v
		if v == "" {
			fields = append(fields, "assignee=cleared")
		} else {
			fields = append(fields, "assignee="+v)
		}
	}
	if len(fields) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one of status, priority, queue or assignee is required"})
		return
	}

	ids, problem := normalizeSOCBulkCaseIDs(req.CaseIDs)
	if problem != "" {
		status := http.StatusBadRequest
		if len(req.CaseIDs) > socCaseBulkMax {
			status = http.StatusUnprocessableEntity
		}
		writeJSON(w, status, map[string]string{"error": problem})
		return
	}

	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	// Department-scoped sessions may only update cases whose linked findings
	// all belong to their department subtree (and never by naming foreign IDs).
	scope, err := a.departmentScopeSet(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if scope != nil {
		if len(scope) == 0 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		scopeIDs := departmentScopeSortedIDs(scope)
		for _, id := range ids {
			ok, scopeErr := a.store.CaseInDepartmentScope(r.Context(), tenant, id, scopeIDs)
			if scopeErr != nil {
				writeError(w, scopeErr)
				return
			}
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
				return
			}
		}
	}

	actor := auditActor(r)
	updated, err := a.store.BulkUpdateSOCCases(r.Context(), tenant, ids, patch, actor)
	if err != nil {
		if errors.Is(err, store.ErrSOCCaseNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		writeError(w, err)
		return
	}

	auditIDs := strings.Join(ids, ",")
	if len(auditIDs) > 1024 {
		auditIDs = auditIDs[:1024] + "..."
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CASE_BULK_UPDATE",
		Details:  fmt.Sprintf("updated=%d %s case_ids=%s", len(updated), strings.Join(fields, " "), auditIDs),
	})
	if a.wsHub != nil {
		a.wsHub.BroadcastTenant(tenant, "case_bulk_updated", map[string]any{
			"case_ids": ids,
			"updated":  len(updated),
			"fields":   fields,
			"actor":    actor,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"updated":  len(updated),
		"case_ids": ids,
		"fields":   fields,
	})
}
