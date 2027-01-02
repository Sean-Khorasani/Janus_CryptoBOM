package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/store"
)

const crisisDrillSchemaVersion = "janus-crisis-drill-v1"

type crisisDrillCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass, warn, fail
	Detail string `json:"detail"`
}

type crisisDrillReadiness struct {
	Ready    bool               `json:"ready"`
	Status   string             `json:"status"` // ready, gaps
	Score    int                `json:"score"`
	Passed   int                `json:"passed"`
	Warnings int                `json:"warnings"`
	Failed   int                `json:"failed"`
	Checks   []crisisDrillCheck `json:"checks"`
	Gaps     []string           `json:"gaps"`
}

type crisisDrillResponse struct {
	SchemaVersion    string                   `json:"schema_version"`
	DrillID          string                   `json:"drill_id"`
	RunAt            time.Time                `json:"run_at"`
	TenantID         string                   `json:"tenant_id"`
	RunBy            string                   `json:"run_by"`
	Title            string                   `json:"title"`
	Scenario         crisis.Scenario          `json:"scenario"`
	Summary          crisis.Summary           `json:"summary"`
	BusinessServices []crisis.BusinessService `json:"business_services"`
	Actions          []crisis.Action          `json:"actions"`
	Readiness        crisisDrillReadiness     `json:"readiness"`
	Persisted        bool                     `json:"persisted"`
}

// crisisDrill handles GET /api/crisis/drills (history) and POST
// /api/crisis/drills (run and persist a tabletop assessment). Drills never
// create plans, queue commands, send notifications or mutate policy.
func (a *API) crisisDrill(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		a.crisisDrillList(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	req, ok := decodeCrisisRequest(r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	scenario, _, status, msg := resolveCrisisScenario(req)
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = scenario.Name
	}
	if !validCrisisTitle(title) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "title must be 1-160 characters without control characters"})
		return
	}
	in, err := a.loadCrisisInput(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	now := time.Now().UTC()
	assessment := crisis.Assess(scenario, in, now)
	checks := make([]crisisDrillCheck, 0, 8)
	addCheck := func(name, status, detail string) {
		checks = append(checks, crisisDrillCheck{Name: name, Status: status, Detail: detail})
	}

	if assessment.Summary.AssetsTotal > 0 {
		addCheck("active_assets", "pass", fmt.Sprintf("%d active asset(s) in tenant", assessment.Summary.AssetsTotal))
	} else {
		addCheck("active_assets", "fail", "no active tenant assets are available for a crisis assessment")
	}
	if assessment.Summary.OpenFindings > 0 {
		addCheck("affected_exposure", "pass", fmt.Sprintf("%d open finding(s) match scenario %s across %d service(s)",
			assessment.Summary.OpenFindings, scenario.ID, assessment.Summary.BusinessServicesAffected))
	} else {
		addCheck("affected_exposure", "warn", fmt.Sprintf("no open findings match scenario %s; drill runs with empty exposure", scenario.ID))
	}

	affectedServices := len(assessment.BusinessServices)
	if affectedServices == 0 {
		addCheck("ownership", "warn", "no affected business services to review for owner coverage")
	} else {
		missingOwners := 0
		for _, svc := range assessment.BusinessServices {
			if len(svc.Owners) == 0 {
				missingOwners++
			}
		}
		if missingOwners > 0 {
			addCheck("ownership", "warn", fmt.Sprintf("%d of %d affected business service(s) have no owner metadata", missingOwners, affectedServices))
		} else {
			addCheck("ownership", "pass", fmt.Sprintf("all %d affected business service(s) have owner metadata", affectedServices))
		}
	}

	if len(assessment.Actions) > 0 {
		addCheck("action_plan", "pass", fmt.Sprintf("%d action(s) generated (auto=%d assisted=%d manual=%d)",
			len(assessment.Actions), assessment.Summary.AutoActions, assessment.Summary.AssistedActions, assessment.Summary.ManualActions))
	} else {
		addCheck("action_plan", "warn", "assessment generated no actions (no matching open exposure)")
	}
	recipes, suggestions, auto := 0, 0, 0
	for _, action := range assessment.Actions {
		if action.RecipeID != "" {
			recipes++
		}
		if action.SuggestionID != "" {
			suggestions++
		}
		if action.Automation == crisis.AutomationAuto {
			auto++
		}
	}
	if recipes > 0 || suggestions > 0 {
		addCheck("automation_paths", "pass", fmt.Sprintf("%d deterministic recipe action(s), %d reviewed suggestion action(s), %d auto total", recipes, suggestions, auto))
	} else {
		addCheck("automation_paths", "warn", "no deterministic recipe or reviewed suggestion path is available for this exposure")
	}

	profile := a.activeProfileForTenantID(r.Context(), tenant)
	switch {
	case strings.TrimSpace(profile.Version) == "":
		addCheck("active_policy", "fail", "no active tenant policy profile could be resolved")
	case len(profile.DeniedAlgorithms) == 0:
		addCheck("active_policy", "warn", fmt.Sprintf("active policy %s has no containment deny list configured", profile.Version))
	default:
		addCheck("active_policy", "pass", fmt.Sprintf("active policy %s denies %d algorithm/pattern(s)", profile.Version, len(profile.DeniedAlgorithms)))
	}

	routes, rerr := a.store.ListNotificationRoutes(r.Context(), tenant)
	if rerr != nil {
		addCheck("notification_routes", "fail", "notification routes could not be loaded")
	} else {
		enabled := 0
		channels := map[string]bool{}
		for _, route := range routes {
			if route.Enabled {
				enabled++
				if strings.TrimSpace(route.Channel) != "" {
					channels[route.Channel] = true
				}
			}
		}
		if enabled == 0 {
			addCheck("notification_routes", "fail", "no enabled notification routes; responders cannot be paged during a crisis")
		} else {
			channelList := make([]string, 0, len(channels))
			for channel := range channels {
				channelList = append(channelList, channel)
			}
			sort.Strings(channelList)
			addCheck("notification_routes", "pass", fmt.Sprintf("%d enabled route(s) across %s", enabled, strings.Join(channelList, ", ")))
		}
	}

	readiness := crisisDrillReadiness{Checks: checks, Gaps: []string{}}
	for _, check := range checks {
		switch check.Status {
		case "pass":
			readiness.Passed++
		case "warn":
			readiness.Warnings++
			readiness.Gaps = append(readiness.Gaps, check.Name+": "+check.Detail)
		default:
			readiness.Failed++
			readiness.Gaps = append(readiness.Gaps, check.Name+": "+check.Detail)
		}
	}
	if len(checks) > 0 {
		readiness.Score = readiness.Passed * 100 / len(checks)
	}
	readiness.Ready = readiness.Failed == 0 && readiness.Warnings == 0
	readiness.Status = "gaps"
	if readiness.Ready {
		readiness.Status = "ready"
	}

	drillID := uuid.NewString()
	actor := auditActor(r)
	response := crisisDrillResponse{
		SchemaVersion:    crisisDrillSchemaVersion,
		DrillID:          drillID,
		RunAt:            now,
		TenantID:         tenant,
		RunBy:            actor,
		Title:            title,
		Scenario:         assessment.Scenario,
		Summary:          assessment.Summary,
		BusinessServices: assessment.BusinessServices,
		Actions:          assessment.Actions,
		Readiness:        readiness,
		Persisted:        true,
	}
	report, err := json.Marshal(response)
	if err != nil {
		writeError(w, err)
		return
	}
	record := &store.CrisisDrill{
		DrillID: drillID, TenantID: tenant, Actor: actor, Title: title, ScenarioID: scenario.ID,
		Ready: readiness.Ready, Status: readiness.Status, Score: readiness.Score,
		Passed: readiness.Passed, Warnings: readiness.Warnings, Failed: readiness.Failed,
		Report: report, CreatedAt: now,
	}
	if err := a.store.CreateCrisisDrill(r.Context(), record); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_DRILL_RUN",
		Details: fmt.Sprintf("drill_id=%s plan_id=none scenario=%s actions=%d services=%d ready=%t passed=%d warnings=%d failed=%d persisted=true tenant=%s",
			drillID, scenario.ID, len(assessment.Actions), len(assessment.BusinessServices),
			readiness.Ready, readiness.Passed, readiness.Warnings, readiness.Failed, tenant),
	})
	writeJSON(w, http.StatusOK, response)
}

// crisisDrillList handles GET /api/crisis/drills?limit=.
func (a *API) crisisDrillList(w http.ResponseWriter, r *http.Request) {
	limit := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 100"})
			return
		}
		limit = n
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	drills, err := a.store.ListCrisisDrills(r.Context(), tenant, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	if drills == nil {
		drills = []store.CrisisDrill{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schema_version": crisisDrillSchemaVersion,
		"drills":         drills,
	})
}

// crisisDrillByID handles GET /api/crisis/drills/{drill_id} and
// GET /api/crisis/drills/{drill_id}/export.
func (a *API) crisisDrillByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/crisis/drills/"), "/")
	if rest == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis drill not found"})
		return
	}
	parts := strings.Split(rest, "/")
	if len(parts) > 2 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis drill not found"})
		return
	}
	drillID, err := url.PathUnescape(parts[0])
	if err != nil || drillID == "" || strings.Contains(drillID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis drill not found"})
		return
	}
	export := false
	if len(parts) == 2 {
		if parts[1] != "export" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis drill route not found"})
			return
		}
		export = true
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	drill, err := a.store.GetCrisisDrill(r.Context(), tenant, drillID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis drill not found"})
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	if len(drill.Report) == 0 {
		writeError(w, errors.New("crisis drill report is empty"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if export {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="crisis-drill-%s.json"`, drill.DrillID))
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "CRISIS_DRILL_EXPORT",
			Details:  fmt.Sprintf("drill_id=%s tenant=%s", drill.DrillID, tenant),
		})
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(drill.Report)
}
