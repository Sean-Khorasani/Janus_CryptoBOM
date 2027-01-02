package httpapi

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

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
	Title            string                   `json:"title"`
	Scenario         crisis.Scenario          `json:"scenario"`
	Summary          crisis.Summary           `json:"summary"`
	BusinessServices []crisis.BusinessService `json:"business_services"`
	Actions          []crisis.Action          `json:"actions"`
	Readiness        crisisDrillReadiness     `json:"readiness"`
	Persisted        bool                     `json:"persisted"`
}

// crisisDrill runs a read-only tabletop assessment of a scenario and returns
// readiness checks for people, routing, policy and remediation paths. It never
// persists a plan, queues commands, sends notifications or mutates policy.
func (a *API) crisisDrill(w http.ResponseWriter, r *http.Request) {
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
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_DRILL_RUN",
		Details: fmt.Sprintf("drill_id=%s plan_id=none scenario=%s actions=%d services=%d ready=%t passed=%d warnings=%d failed=%d tenant=%s",
			drillID, scenario.ID, len(assessment.Actions), len(assessment.BusinessServices),
			readiness.Ready, readiness.Passed, readiness.Warnings, readiness.Failed, tenant),
	})
	writeJSON(w, http.StatusOK, crisisDrillResponse{
		SchemaVersion:    crisisDrillSchemaVersion,
		DrillID:          drillID,
		RunAt:            now,
		TenantID:         tenant,
		Title:            title,
		Scenario:         assessment.Scenario,
		Summary:          assessment.Summary,
		BusinessServices: assessment.BusinessServices,
		Actions:          assessment.Actions,
		Readiness:        readiness,
		Persisted:        false,
	})
}
