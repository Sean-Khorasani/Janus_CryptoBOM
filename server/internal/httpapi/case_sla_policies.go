package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

const defaultCaseSLAEscalationCooldownMinutes = 240

var socCaseSLAPriorityOrder = []string{"low", "medium", "high", "critical"}

type caseSLAPolicyView struct {
	Priority                  string     `json:"priority"`
	ResolutionHours           int        `json:"resolution_hours"`
	EscalationCooldownMinutes int        `json:"escalation_cooldown_minutes"`
	Configured                bool       `json:"configured"`
	UpdatedBy                 string     `json:"updated_by,omitempty"`
	UpdatedAt                 *time.Time `json:"updated_at,omitempty"`
}

func caseSLAPolicyViewFor(priority string, stored *store.CaseSLAPolicy) caseSLAPolicyView {
	if stored == nil {
		return caseSLAPolicyView{
			Priority: priority, ResolutionHours: 0,
			EscalationCooldownMinutes: defaultCaseSLAEscalationCooldownMinutes,
			Configured:                false,
		}
	}
	return caseSLAPolicyView{
		Priority: priority, ResolutionHours: stored.ResolutionHours,
		EscalationCooldownMinutes: stored.EscalationCooldownMinutes,
		Configured:                true, UpdatedBy: stored.UpdatedBy, UpdatedAt: stored.UpdatedAt,
	}
}

func (a *API) caseSLAPolicyViews(w http.ResponseWriter, r *http.Request, tenant string) ([]caseSLAPolicyView, bool) {
	stored, err := a.store.ListCaseSLAPolicies(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return nil, false
	}
	byPriority := map[string]*store.CaseSLAPolicy{}
	for i := range stored {
		byPriority[stored[i].Priority] = &stored[i]
	}
	out := make([]caseSLAPolicyView, 0, len(socCaseSLAPriorityOrder))
	for _, priority := range socCaseSLAPriorityOrder {
		out = append(out, caseSLAPolicyViewFor(priority, byPriority[priority]))
	}
	return out, true
}

// caseSLAPolicies handles GET /api/cases/sla-policies.
func (a *API) caseSLAPolicies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	views, ok := a.caseSLAPolicyViews(w, r, tenant)
	if !ok {
		return
	}
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(views)))
	writeJSON(w, http.StatusOK, views)
}

func parseCaseSLAPriority(raw string) (string, bool) {
	priority := strings.ToLower(strings.TrimSpace(raw))
	if !socCasePriorities[priority] {
		return "", false
	}
	return priority, true
}

// caseSLAPolicyItem handles GET/PUT/DELETE /api/cases/sla-policies/{priority}.
func (a *API) caseSLAPolicyItem(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.URL.Path, "/api/cases/sla-policies/")
	rawPriority, err := url.PathUnescape(strings.TrimSuffix(raw, "/"))
	if err != nil || strings.Contains(rawPriority, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "case SLA policy not found"})
		return
	}
	priority, ok := parseCaseSLAPriority(rawPriority)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "priority must be one of low, medium, high, critical"})
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		stored, err := a.store.GetCaseSLAPolicy(r.Context(), tenant, priority)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		if errors.Is(err, pgx.ErrNoRows) {
			stored = nil
		}
		writeJSON(w, http.StatusOK, caseSLAPolicyViewFor(priority, stored))
	case http.MethodPut:
		if !requireAdminRole(w, r) {
			return
		}
		var req struct {
			ResolutionHours           int `json:"resolution_hours"`
			EscalationCooldownMinutes int `json:"escalation_cooldown_minutes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if req.ResolutionHours < 1 || req.ResolutionHours > 720 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "resolution_hours must be between 1 and 720"})
			return
		}
		if req.EscalationCooldownMinutes == 0 {
			req.EscalationCooldownMinutes = defaultCaseSLAEscalationCooldownMinutes
		}
		if req.EscalationCooldownMinutes < 5 || req.EscalationCooldownMinutes > 1440 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "escalation_cooldown_minutes must be between 5 and 1440"})
			return
		}
		saved, err := a.store.UpsertCaseSLAPolicy(r.Context(), &store.CaseSLAPolicy{
			TenantID: tenant, Priority: priority,
			ResolutionHours:           req.ResolutionHours,
			EscalationCooldownMinutes: req.EscalationCooldownMinutes,
			UpdatedBy:                 actor,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "CASE_SLA_POLICY_UPDATE",
			Details: fmt.Sprintf("priority=%s resolution_hours=%d escalation_cooldown_minutes=%d tenant=%s",
				priority, saved.ResolutionHours, saved.EscalationCooldownMinutes, tenant),
		})
		writeJSON(w, http.StatusOK, caseSLAPolicyViewFor(priority, saved))
	case http.MethodDelete:
		if !requireAdminRole(w, r) {
			return
		}
		deleted, err := a.store.DeleteCaseSLAPolicy(r.Context(), tenant, priority)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case SLA policy not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "CASE_SLA_POLICY_DELETE",
			Details: fmt.Sprintf("priority=%s tenant=%s", priority, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "priority": priority})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
