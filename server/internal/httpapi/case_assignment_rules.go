package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

func normalizeCaseAssignees(raw []string) ([]string, string) {
	if len(raw) == 0 {
		return nil, "assignees must contain at least one username"
	}
	if len(raw) > 50 {
		return nil, "assignees must contain at most 50 usernames"
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		name := strings.TrimSpace(item)
		if !validCaseUsername(name) || strings.Contains(name, ",") {
			return nil, "assignees must be usernames of 1-120 characters without whitespace, commas or control characters"
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, "assignees must contain at least one username"
	}
	return out, ""
}

// caseAssignmentRules handles GET /api/cases/assignment-rules.
func (a *API) caseAssignmentRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	rules, err := a.store.ListCaseAssignmentRules(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	if rules == nil {
		rules = []store.CaseAssignmentRule{}
	}
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(rules)))
	writeJSON(w, http.StatusOK, rules)
}

// caseAssignmentRuleItem handles GET/PUT/DELETE /api/cases/assignment-rules/{queue}.
func (a *API) caseAssignmentRuleItem(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.URL.Path, "/api/cases/assignment-rules/")
	rawQueue, err := url.PathUnescape(strings.TrimSuffix(raw, "/"))
	if err != nil || strings.Contains(rawQueue, "/") || !validRiskText(rawQueue, 64, false, false) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "queue must be 1-64 characters without control characters"})
		return
	}
	queue := rawQueue
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		rule, err := a.store.GetCaseAssignmentRule(r.Context(), tenant, queue)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "assignment rule not found"})
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rule)
	case http.MethodPut:
		if !requireAdminRole(w, r) {
			return
		}
		var req struct {
			Assignees []string `json:"assignees"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		assignees, problem := normalizeCaseAssignees(req.Assignees)
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		saved, err := a.store.UpsertCaseAssignmentRule(r.Context(), &store.CaseAssignmentRule{
			TenantID: tenant, Queue: queue, Assignees: assignees, UpdatedBy: actor,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "CASE_ASSIGNMENT_RULE_UPDATE",
			Details: fmt.Sprintf("queue=%s assignees=%s tenant=%s", queue, strings.Join(saved.Assignees, ","), tenant),
		})
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if !requireAdminRole(w, r) {
			return
		}
		deleted, err := a.store.DeleteCaseAssignmentRule(r.Context(), tenant, queue)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "assignment rule not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "CASE_ASSIGNMENT_RULE_DELETE",
			Details: fmt.Sprintf("queue=%s tenant=%s", queue, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "queue": queue})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// socCaseAutoAssign handles POST /api/cases/{case_id}/auto-assign: assigns the
// next round-robin username from the tenant rule for the case's queue.
func (a *API) socCaseAutoAssign(w http.ResponseWriter, r *http.Request, caseID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	current, ok := a.getSOCCaseScoped(w, r, tenant, caseID)
	if !ok {
		return
	}
	if current.MergedIntoCaseID != "" || socCaseTerminal(current.Status) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot auto-assign a closed or merged case"})
		return
	}
	assignee, found, err := a.store.NextCaseAssignment(r.Context(), tenant, current.Queue)
	if err != nil {
		writeError(w, err)
		return
	}
	if !found {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "no assignment rule for queue"})
		return
	}
	saved, err := a.store.AssignSOCCase(r.Context(), tenant, caseID, assignee, auditActor(r))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Action:  "CASE_AUTO_ASSIGN",
		Details: fmt.Sprintf("case_id=%s queue=%s assignee=%s", caseID, current.Queue, assignee),
	})
	writeJSON(w, http.StatusOK, saved)
}
