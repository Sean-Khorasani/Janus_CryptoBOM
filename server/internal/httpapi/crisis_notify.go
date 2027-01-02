package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/notify"
	"github.com/janus-cbom/janus/server/internal/store"
)

type crisisNotifyRequest struct {
	Event       string   `json:"event"`
	RouteIDs    []string `json:"route_ids"`
	IgnoreDedup bool     `json:"ignore_dedup"`
	DryRun      bool     `json:"dry_run"`
}

type crisisNotifyResponse struct {
	PlanID    string                   `json:"plan_id"`
	Event     string                   `json:"event"`
	DryRun    bool                     `json:"dry_run"`
	Severity  int                      `json:"severity"`
	FindingID string                   `json:"finding_id"`
	Alert     notify.Alert             `json:"alert"`
	Delivered int                      `json:"delivered"`
	Queued    int                      `json:"queued"`
	Skipped   int                      `json:"skipped"`
	Failed    int                      `json:"failed"`
	Results   []notify.DispatchOutcome `json:"results"`
}

var validCrisisNotifyEvents = map[string]bool{
	"summary":      true,
	"containment":  true,
	"verification": true,
}

func crisisSeverityValue(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 3
	}
}

func crisisNotifyRule(event string) string {
	switch event {
	case "containment":
		return "JANUS-CRISIS-CONTAINMENT"
	case "verification":
		return "JANUS-CRISIS-VERIFY"
	default:
		return "JANUS-CRISIS-PLAN"
	}
}

func crisisNotifyAlert(plan *crisis.Plan, event, tenant string) notify.Alert {
	titlePrefix := "Crypto crisis plan"
	switch event {
	case "containment":
		titlePrefix = "Crypto crisis containment"
	case "verification":
		titlePrefix = "Crypto crisis verification"
	}
	progress := plan.Progress
	containment := "inactive"
	if plan.ContainmentPolicyVersion != "" {
		containment = fmt.Sprintf("active %s", plan.ContainmentPolicyVersion)
		if plan.PreviousPolicyVersion != "" {
			containment += fmt.Sprintf(" (previous %s)", plan.PreviousPolicyVersion)
		}
		if plan.ContainmentActivatedBy != "" {
			containment += fmt.Sprintf(" by %s", plan.ContainmentActivatedBy)
		}
		if plan.ContainmentActivatedAt != nil {
			containment += fmt.Sprintf(" at %s", plan.ContainmentActivatedAt.UTC().Format("2006-01-02T15:04:05Z"))
		}
	}
	topActions := make([]string, 0, 5)
	for _, action := range plan.Actions {
		if len(topActions) >= 5 {
			break
		}
		host := action.Hostname
		if host == "" {
			host = action.HostUUID
		}
		topActions = append(topActions, fmt.Sprintf("%s %s on %s [%s, %s]",
			action.PriorityLevel, action.Title, host, action.Automation, action.Status))
	}
	description := fmt.Sprintf(
		"Plan %s (%s): %s | Scenario %s (%s); affected algorithms: %s | Business services affected: %d | "+
			"Findings open=%d critical=%d high=%d | Actions open=%d in_progress=%d blocked=%d done=%d dismissed=%d | "+
			"Containment: %s",
		plan.PlanID, plan.Status, plan.Title,
		plan.Scenario.ID, plan.Severity, strings.Join(plan.Scenario.AffectedAlgorithms, ","),
		plan.Summary.BusinessServicesAffected,
		plan.Summary.OpenFindings, plan.Summary.CriticalFindings, plan.Summary.HighFindings,
		progress.Open, progress.InProgress, progress.Blocked, progress.Done, progress.Dismissed,
		containment,
	)
	if len(topActions) > 0 {
		description += " | Top actions: " + strings.Join(topActions, "; ")
	}
	return notify.Alert{
		Title:       titlePrefix + ": " + plan.Title,
		Severity:    crisisSeverityValue(plan.Severity),
		Hostname:    "crisis-response",
		HostUUID:    plan.PlanID,
		Algorithm:   strings.Join(plan.Scenario.AffectedAlgorithms, ","),
		FindingID:   "crisis-" + plan.PlanID + "-" + event,
		Description: crisisTruncateRunes(description, 2000),
		PolicyRule:  crisisNotifyRule(event),
		TenantID:    tenant,
	}
}

// crisisPlanNotify handles POST /api/crisis/plans/{plan_id}/notify. It
// dispatches a structured crisis alert (summary, containment or verification
// event) through the tenant's notification routes (chat, email, webhook, SIEM
// and ITSM channels) with existing dedup/quiet-hours/retry semantics. Dry-run
// returns the rendered alert without sending or recording deliveries.
func (a *API) crisisPlanNotify(w http.ResponseWriter, r *http.Request, tenant, planID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	plan, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID)
	if !ok {
		return
	}
	var req crisisNotifyRequest
	if r.Body != nil {
		dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
	}
	req.Event = strings.ToLower(strings.TrimSpace(req.Event))
	if req.Event == "" {
		req.Event = "summary"
	}
	if !validCrisisNotifyEvents[req.Event] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "event must be summary, containment or verification"})
		return
	}
	if len(req.RouteIDs) > 50 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "route_ids must contain at most 50 entries"})
		return
	}
	routeIDs := make([]string, 0, len(req.RouteIDs))
	seen := map[string]bool{}
	for _, id := range req.RouteIDs {
		id = strings.TrimSpace(id)
		if id == "" || len(id) > 128 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "route_ids entries must be 1-128 characters"})
			return
		}
		if !seen[id] {
			seen[id] = true
			routeIDs = append(routeIDs, id)
		}
	}
	for _, id := range routeIDs {
		if _, err := a.store.GetNotificationRoute(r.Context(), tenant, id); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "notification route not found"})
				return
			}
			writeError(w, err)
			return
		}
	}

	alert := crisisNotifyAlert(plan, req.Event, tenant)
	resp := crisisNotifyResponse{
		PlanID: planID, Event: req.Event, DryRun: req.DryRun,
		Severity: alert.Severity, FindingID: alert.FindingID, Alert: alert,
		Results: []notify.DispatchOutcome{},
	}
	if !req.DryRun {
		outcomes := notify.DispatchDetailed(r.Context(), a.store, tenant, alert,
			notify.DispatchOptions{RouteIDs: routeIDs, IgnoreDedup: req.IgnoreDedup},
			a.notifyClient, a.smtpSend)
		resp.Results = outcomes
		for _, outcome := range outcomes {
			switch outcome.Status {
			case "success":
				resp.Delivered++
			case "pending":
				resp.Queued++
			case "retrying", "failed", "error":
				resp.Failed++
			default:
				resp.Skipped++
			}
		}
	}
	routeSummary := "all"
	if len(routeIDs) > 0 {
		routeSummary = strings.Join(routeIDs, ",")
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "CRISIS_PLAN_NOTIFY",
		Details: fmt.Sprintf("plan_id=%s event=%s tenant=%s dry_run=%t route_ids=%s delivered=%d queued=%d skipped=%d failed=%d finding_id=%s",
			planID, req.Event, tenant, req.DryRun, routeSummary,
			resp.Delivered, resp.Queued, resp.Skipped, resp.Failed, alert.FindingID),
	})
	writeJSON(w, http.StatusOK, resp)
}
