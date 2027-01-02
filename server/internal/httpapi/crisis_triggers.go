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
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/store"
)

const crisisTriggerSchemaVersion = "janus-crisis-trigger-v1"

type crisisTriggerRequest struct {
	Name               *string   `json:"name"`
	Enabled            *bool     `json:"enabled"`
	ScenarioID         *string   `json:"scenario_id"`
	AffectedAlgorithms *[]string `json:"affected_algorithms"`
	Title              *string   `json:"title"`
	MinSeverity        *int      `json:"min_severity"`
	MinFindings        *int      `json:"min_findings"`
	AutoContain        *bool     `json:"auto_contain"`
	CooldownMinutes    *int      `json:"cooldown_minutes"`
}

func decodeCrisisTriggerRequest(r *http.Request) (crisisTriggerRequest, bool) {
	var req crisisTriggerRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 32<<10))
	if err := dec.Decode(&req); err != nil {
		return req, false
	}
	return req, true
}

func validCrisisTriggerName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 128 {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func normalizeAffectedAlgorithms(values []string) []string {
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// applyCrisisTriggerRequest applies provided fields and validates the rule.
// It returns an HTTP status and message when validation fails.
func applyCrisisTriggerRequest(rule *store.CrisisTriggerRule, req crisisTriggerRequest, creating bool) (int, string) {
	if req.Name != nil {
		rule.Name = strings.TrimSpace(*req.Name)
	}
	if req.Enabled != nil {
		rule.Enabled = *req.Enabled
	}
	if req.Title != nil {
		rule.Title = strings.TrimSpace(*req.Title)
	}
	if req.MinSeverity != nil {
		rule.MinSeverity = *req.MinSeverity
	}
	if req.MinFindings != nil {
		rule.MinFindings = *req.MinFindings
	}
	if req.AutoContain != nil {
		rule.AutoContain = *req.AutoContain
	}
	if req.CooldownMinutes != nil {
		rule.CooldownMinutes = *req.CooldownMinutes
	}
	if req.ScenarioID != nil {
		rule.ScenarioID = strings.TrimSpace(*req.ScenarioID)
		if rule.ScenarioID != "" && req.AffectedAlgorithms == nil {
			rule.AffectedAlgorithms = []string{}
		}
	}
	if req.AffectedAlgorithms != nil {
		rule.AffectedAlgorithms = normalizeAffectedAlgorithms(*req.AffectedAlgorithms)
		if rule.ScenarioID != "" && req.ScenarioID == nil {
			rule.ScenarioID = ""
		}
	} else if creating {
		rule.AffectedAlgorithms = normalizeAffectedAlgorithms(rule.AffectedAlgorithms)
	}
	if creating {
		if req.Enabled == nil {
			rule.Enabled = true
		}
		if req.MinSeverity == nil {
			rule.MinSeverity = 5
		}
		if req.MinFindings == nil {
			rule.MinFindings = 1
		}
		if req.CooldownMinutes == nil {
			rule.CooldownMinutes = 60
		}
	}
	if !validCrisisTriggerName(rule.Name) {
		return http.StatusBadRequest, "name must be 1-128 characters without control characters"
	}
	if rule.Title != "" && !validCrisisTitle(rule.Title) {
		return http.StatusBadRequest, "title must be 1-160 characters without control characters"
	}
	if rule.MinSeverity < 1 || rule.MinSeverity > 5 {
		return http.StatusBadRequest, "min_severity must be between 1 and 5"
	}
	if rule.MinFindings < 1 || rule.MinFindings > 1000 {
		return http.StatusBadRequest, "min_findings must be between 1 and 1000"
	}
	if rule.CooldownMinutes < 0 || rule.CooldownMinutes > 10080 {
		return http.StatusBadRequest, "cooldown_minutes must be between 0 and 10080"
	}
	if rule.ScenarioID != "" && len(normalizeAffectedAlgorithms(rule.AffectedAlgorithms)) > 0 {
		return http.StatusBadRequest, "provide either scenario_id or affected_algorithms, not both"
	}
	scenario, err := crisis.ResolveScenario(rule.ScenarioID, rule.AffectedAlgorithms, "")
	if err != nil {
		return http.StatusBadRequest, err.Error()
	}
	if rule.ScenarioID != "" {
		rule.ScenarioID = scenario.ID
		rule.AffectedAlgorithms = []string{}
	} else {
		rule.AffectedAlgorithms = append([]string{}, scenario.AffectedAlgorithms...)
	}
	return 0, ""
}

func crisisTriggerAuditDetails(rule *store.CrisisTriggerRule) string {
	scenario := rule.ScenarioID
	if scenario == "" {
		scenario = "custom:" + strings.Join(rule.AffectedAlgorithms, ",")
	}
	return fmt.Sprintf("rule_id=%s name=%s scenario=%s title=%s min_severity=%d min_findings=%d auto_contain=%t cooldown_minutes=%d enabled=%t tenant=%s",
		rule.RuleID, rule.Name, scenario, rule.Title, rule.MinSeverity, rule.MinFindings,
		rule.AutoContain, rule.CooldownMinutes, rule.Enabled, rule.TenantID)
}

// crisisTriggers handles GET/POST /api/crisis/triggers.
func (a *API) crisisTriggers(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	switch r.Method {
	case http.MethodGet:
		rules, err := a.store.ListCrisisTriggerRules(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if rules == nil {
			rules = []store.CrisisTriggerRule{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema_version": crisisTriggerSchemaVersion,
			"triggers":       rules,
		})
	case http.MethodPost:
		req, ok := decodeCrisisTriggerRequest(r)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		rule := store.CrisisTriggerRule{TenantID: tenant, CreatedBy: auditActor(r)}
		if status, msg := applyCrisisTriggerRequest(&rule, req, true); status != 0 {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
		if err := a.store.UpsertCrisisTriggerRuleForTenant(r.Context(), tenant, &rule); err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "trigger rule name already exists in tenant"})
				return
			}
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "trigger rule not found in tenant"})
				return
			}
			writeError(w, err)
			return
		}
		saved, err := a.store.GetCrisisTriggerRule(r.Context(), tenant, rule.RuleID)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "CRISIS_TRIGGER_SAVE",
			Details:  crisisTriggerAuditDetails(saved),
		})
		writeJSON(w, http.StatusCreated, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// crisisTriggerByID handles /api/crisis/triggers/{rule_id} and
// /api/crisis/triggers/{rule_id}/evaluate.
func (a *API) crisisTriggerByID(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/crisis/triggers/"), "/")
	if rest == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis trigger rule not found"})
		return
	}
	parts := strings.Split(rest, "/")
	ruleID, err := url.PathUnescape(parts[0])
	if err != nil || ruleID == "" || strings.Contains(ruleID, "/") || len(parts) > 2 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis trigger rule not found"})
		return
	}
	if len(parts) == 2 {
		if parts[1] != "evaluate" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis trigger route not found"})
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		rule, err := a.store.GetCrisisTriggerRule(r.Context(), tenant, ruleID)
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis trigger rule not found"})
			return
		}
		if err != nil {
			writeError(w, err)
			return
		}
		outcome, err := a.evaluateCrisisTriggerRule(r.Context(), rule, auditActor(r), time.Now().UTC())
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, outcome)
		return
	}
	rule, err := a.store.GetCrisisTriggerRule(r.Context(), tenant, ruleID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis trigger rule not found"})
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, rule)
	case http.MethodPut:
		req, ok := decodeCrisisTriggerRequest(r)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if status, msg := applyCrisisTriggerRequest(rule, req, false); status != 0 {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
		rule.UpdatedAt = time.Now().UTC()
		if err := a.store.UpsertCrisisTriggerRuleForTenant(r.Context(), tenant, rule); err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "trigger rule name already exists in tenant"})
				return
			}
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "trigger rule not found in tenant"})
				return
			}
			writeError(w, err)
			return
		}
		saved, err := a.store.GetCrisisTriggerRule(r.Context(), tenant, rule.RuleID)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "CRISIS_TRIGGER_SAVE",
			Details:  crisisTriggerAuditDetails(saved),
		})
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		deleted, err := a.store.DeleteCrisisTriggerRule(r.Context(), tenant, ruleID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis trigger rule not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "CRISIS_TRIGGER_DELETE",
			Details:  fmt.Sprintf("rule_id=%s name=%s tenant=%s", rule.RuleID, rule.Name, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "rule_id": rule.RuleID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
