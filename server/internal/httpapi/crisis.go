package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/recipes"
	"github.com/janus-cbom/janus/server/internal/store"
)

type crisisRequest struct {
	ScenarioID         string   `json:"scenario_id"`
	AffectedAlgorithms []string `json:"affected_algorithms"`
	Title              string   `json:"title"`
	ChangeTicket       string   `json:"change_ticket"`
}

func decodeCrisisRequest(r *http.Request) (crisisRequest, bool) {
	var req crisisRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		return req, false
	}
	return req, true
}

func validCrisisTitle(title string) bool {
	if strings.TrimSpace(title) == "" || len([]rune(title)) > 160 {
		return false
	}
	for _, r := range title {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func resolveCrisisScenario(req crisisRequest) (crisis.Scenario, string, int, string) {
	scenario, err := crisis.ResolveScenario(req.ScenarioID, req.AffectedAlgorithms, req.Title)
	if err != nil {
		if errors.Is(err, crisis.ErrUnknownScenario) {
			return crisis.Scenario{}, "", http.StatusNotFound, err.Error()
		}
		return crisis.Scenario{}, "", http.StatusBadRequest, err.Error()
	}
	ticket, ticketErr := normalizeMigrationChangeTicket(req.ChangeTicket)
	if ticketErr != "" {
		return crisis.Scenario{}, "", http.StatusBadRequest, ticketErr
	}
	return scenario, ticket, 0, ""
}

// loadCrisisFindings pages through tenant findings up to a 5,000-row cap so a
// crisis assessment is not silently limited to a single findings page.
func (a *API) loadCrisisFindings(ctx context.Context, tenant string) ([]store.Finding, error) {
	const pageSize = 500
	const maxTotal = 5000
	out := []store.Finding{}
	for offset := 0; offset < maxTotal; offset += pageSize {
		page, total, err := a.store.FindingsPaginated(ctx, store.QueryParams{
			Limit: pageSize, Offset: offset, TenantID: tenant,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) == 0 || int64(len(out)) >= total {
			break
		}
	}
	return out, nil
}

func (a *API) loadCrisisInput(ctx context.Context, tenant string) (crisis.Input, error) {
	assets, err := a.store.Assets(ctx, tenant)
	if err != nil {
		return crisis.Input{}, err
	}
	meta, err := a.store.ListAssetMetadataForTenant(ctx, tenant)
	if err != nil {
		return crisis.Input{}, err
	}
	findings, err := a.loadCrisisFindings(ctx, tenant)
	if err != nil {
		return crisis.Input{}, err
	}
	suggestions, err := a.store.ListSuggestionsForTenant(ctx, tenant)
	if err != nil {
		return crisis.Input{}, err
	}
	migrations, err := a.store.Migrations(ctx, tenant)
	if err != nil {
		return crisis.Input{}, err
	}
	in := crisis.Input{
		Assets:      make([]crisis.AssetInput, 0, len(assets)),
		Metadata:    make([]crisis.MetadataInput, 0, len(meta)),
		Findings:    make([]crisis.FindingInput, 0, len(findings)),
		Suggestions: make([]crisis.SuggestionInput, 0, len(suggestions)),
		Migrations:  make([]crisis.MigrationInput, 0, len(migrations)),
	}
	for _, asset := range assets {
		in.Assets = append(in.Assets, crisis.AssetInput{HostUUID: asset.HostUUID, Hostname: asset.Hostname})
	}
	for _, m := range meta {
		in.Metadata = append(in.Metadata, crisis.MetadataInput{
			HostUUID: m.HostUUID, Owner: m.Owner, BusinessService: m.BusinessService,
			Criticality: m.Criticality, LifecycleStatus: m.LifecycleStatus, Tags: m.Tags,
		})
	}
	for _, f := range findings {
		in.Findings = append(in.Findings, crisis.FindingInput{
			FindingID: f.FindingID, HostUUID: f.HostUUID, Hostname: f.Hostname,
			Severity: int(f.Severity), Title: f.Title, Description: f.Description,
			AssetRef: f.AssetRef, Algorithm: f.Algorithm, PolicyRuleID: f.PolicyRuleID,
			MigrationProfile: f.MigrationProfile, Status: f.Status, Confidence: f.Confidence,
		})
	}
	for _, s := range suggestions {
		in.Suggestions = append(in.Suggestions, crisis.SuggestionInput{
			SuggestionID: s.SuggestionID, FindingID: s.FindingID, RecommendationType: s.RecommendationType,
			TargetAlgorithm: s.TargetAlgorithm, CandidatePatch: s.CandidatePatch,
			ValidationStatus: s.ValidationStatus, ValidationDetail: s.ValidationDetail,
			ReviewDecision: s.ReviewDecision, ReviewedBy: s.ReviewedBy, CreatedAt: s.CreatedAt,
		})
	}
	for _, m := range migrations {
		in.Migrations = append(in.Migrations, crisis.MigrationInput{
			CommandID: m.CommandID, HostUUID: m.HostUUID, TargetService: m.TargetService,
			State: int(m.State), DryRun: m.DryRun,
		})
	}
	return in, nil
}

// crisisScenarios handles GET /api/crisis/scenarios (any authenticated role).
func (a *API) crisisScenarios(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schema_version": crisis.SchemaVersion,
		"scenarios":      crisis.Scenarios(),
		"recipes":        recipes.Catalog(),
	})
}

// crisisAssess handles POST /api/crisis/assess: read-only prioritized exposure
// assessment and draft action plan for a built-in or custom crisis scenario.
func (a *API) crisisAssess(w http.ResponseWriter, r *http.Request) {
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
	in, err := a.loadCrisisInput(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, crisis.Assess(scenario, in, time.Now().UTC()))
}

// crisisPlans handles GET/POST /api/crisis/plans.
func (a *API) crisisPlans(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	switch r.Method {
	case http.MethodGet:
		plans, err := a.store.ListCrisisPlans(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(plans)))
		writeJSON(w, http.StatusOK, plans)
	case http.MethodPost:
		req, ok := decodeCrisisRequest(r)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		scenario, ticket, status, msg := resolveCrisisScenario(req)
		if status != 0 {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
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
		assessment := crisis.Assess(scenario, in, time.Now().UTC())
		actor := auditActor(r)
		plan := &crisis.Plan{
			TenantID:         tenant,
			Title:            title,
			ScenarioID:       scenario.ID,
			Severity:         scenario.Severity,
			Status:           crisis.PlanStatusActive,
			ChangeTicket:     ticket,
			CreatedBy:        actor,
			SchemaVersion:    crisis.SchemaVersion,
			Scenario:         assessment.Scenario,
			Summary:          assessment.Summary,
			BusinessServices: assessment.BusinessServices,
			Actions:          assessment.Actions,
		}
		if err := a.store.CreateCrisisPlan(r.Context(), plan); err != nil {
			writeError(w, err)
			return
		}
		a.enrichCrisisPlanSLA(r.Context(), tenant, plan, time.Now().UTC())
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "CRISIS_PLAN_CREATE",
			Details: fmt.Sprintf("plan_id=%s scenario=%s actions=%d auto=%d assisted=%d manual=%d services=%d",
				plan.PlanID, scenario.ID, len(plan.Actions), plan.Summary.AutoActions,
				plan.Summary.AssistedActions, plan.Summary.ManualActions, len(plan.BusinessServices)),
		})
		writeJSON(w, http.StatusCreated, plan)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *API) loadCrisisPlanForRequest(w http.ResponseWriter, r *http.Request, tenant, planID string) (*crisis.Plan, bool) {
	plan, err := a.store.GetCrisisPlan(r.Context(), tenant, planID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis plan not found"})
		return nil, false
	}
	if err != nil {
		writeError(w, err)
		return nil, false
	}
	a.enrichCrisisPlanSLA(r.Context(), tenant, plan, time.Now().UTC())
	return plan, true
}

// crisisPlanByID handles /api/crisis/plans/{plan_id} and its sub-routes.
func (a *API) crisisPlanByID(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/crisis/plans/"), "/")
	if rest == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis plan not found"})
		return
	}
	parts := strings.Split(rest, "/")
	planID, err := url.PathUnescape(parts[0])
	if err != nil || planID == "" || strings.Contains(planID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis plan not found"})
		return
	}
	switch {
	case len(parts) == 1:
		a.crisisPlanItem(w, r, tenant, planID)
	case len(parts) == 2 && parts[1] == "execute":
		a.crisisPlanExecute(w, r, tenant, planID)
	case len(parts) == 2 && parts[1] == "cases":
		a.crisisPlanCases(w, r, tenant, planID)
	case len(parts) == 2 && parts[1] == "verify":
		a.crisisPlanVerify(w, r, tenant, planID)
	case len(parts) == 2 && parts[1] == "notify":
		a.crisisPlanNotify(w, r, tenant, planID)
	case len(parts) == 2 && parts[1] == "narrative":
		a.crisisPlanNarrative(w, r, tenant, planID)
	case len(parts) == 2 && parts[1] == "narratives":
		a.crisisPlanNarratives(w, r, tenant, planID)
	case len(parts) == 2 && parts[1] == "traffic-blocks":
		a.crisisPlanTrafficBlocks(w, r, tenant, planID)
	case len(parts) == 3 && parts[1] == "actions":
		actionID, aerr := url.PathUnescape(parts[2])
		if aerr != nil || actionID == "" || strings.Contains(actionID, "/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis action not found"})
			return
		}
		a.crisisActionItem(w, r, tenant, planID, actionID)
	case len(parts) == 3 && parts[1] == "containment" && (parts[2] == "activate" || parts[2] == "revert"):
		a.crisisPlanContainment(w, r, tenant, planID, parts[2])
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis route not found"})
	}
}

func (a *API) crisisPlanItem(w http.ResponseWriter, r *http.Request, tenant, planID string) {
	switch r.Method {
	case http.MethodGet:
		plan, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, plan)
	case http.MethodPut:
		var body struct {
			Status string `json:"status"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		status := strings.ToLower(strings.TrimSpace(body.Status))
		if status != crisis.PlanStatusActive && status != crisis.PlanStatusMitigating && status != crisis.PlanStatusResolved {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be active, mitigating or resolved"})
			return
		}
		updated, err := a.store.UpdateCrisisPlanStatus(r.Context(), tenant, planID, status, time.Now().UTC())
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis plan not found"})
			return
		}
		if err != nil {
			writeError(w, err)
			return
		}
		a.enrichCrisisPlanSLA(r.Context(), tenant, updated, time.Now().UTC())
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "CRISIS_PLAN_STATUS",
			Details:  fmt.Sprintf("plan_id=%s status=%s", planID, status),
		})
		writeJSON(w, http.StatusOK, updated)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *API) crisisActionItem(w http.ResponseWriter, r *http.Request, tenant, planID, actionID string) {
	if r.Method != http.MethodPut {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Status    string  `json:"status"`
		LastError *string `json:"last_error"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	status := strings.ToLower(strings.TrimSpace(body.Status))
	switch status {
	case crisis.ActionStatusOpen, crisis.ActionStatusInProgress, crisis.ActionStatusBlocked,
		crisis.ActionStatusDone, crisis.ActionStatusDismissed:
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be one of open, in_progress, blocked, done, dismissed"})
		return
	}
	plan, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID)
	if !ok {
		return
	}
	var existing *crisis.Action
	for i := range plan.Actions {
		if plan.Actions[i].ActionID == actionID {
			existing = &plan.Actions[i]
			break
		}
	}
	if existing == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis action not found"})
		return
	}
	lastError := existing.LastError
	if body.LastError != nil {
		lastError = strings.TrimSpace(*body.LastError)
		if len([]rune(lastError)) > 500 || strings.ContainsAny(lastError, "\r\n\x00") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "last_error must be at most 500 characters without control characters"})
			return
		}
	}
	updated, err := a.store.UpdateCrisisAction(r.Context(), tenant, planID, actionID, status, "", "", lastError)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis action not found"})
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	applyCrisisActionSLA(updated, plan.CreatedAt, a.crisisSLAHours(r.Context(), tenant), time.Now().UTC())
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "CRISIS_ACTION_STATUS",
		Details:  fmt.Sprintf("plan_id=%s action_id=%s status=%s", planID, actionID, status),
	})
	writeJSON(w, http.StatusOK, updated)
}

type crisisExecuteResult struct {
	ActionID   string `json:"action_id"`
	FindingID  string `json:"finding_id,omitempty"`
	Status     string `json:"status"`
	CommandID  string `json:"command_id,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type crisisExecuteResponse struct {
	PlanID    string                `json:"plan_id"`
	DryRun    bool                  `json:"dry_run"`
	Attempted int                   `json:"attempted"`
	Enqueued  int                   `json:"enqueued"`
	Blocked   int                   `json:"blocked"`
	Skipped   int                   `json:"skipped"`
	Results   []crisisExecuteResult `json:"results"`
}

func (a *API) crisisPlanExecute(w http.ResponseWriter, r *http.Request, tenant, planID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		DryRun       *bool    `json:"dry_run"`
		ChangeTicket string   `json:"change_ticket"`
		ActionIDs    []string `json:"action_ids"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
	}
	dryRun := true
	if body.DryRun != nil {
		dryRun = *body.DryRun
	}
	ticket, ticketErr := normalizeMigrationChangeTicket(body.ChangeTicket)
	if ticketErr != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": ticketErr})
		return
	}
	if !dryRun && !requireStepUpRequest(w, r, a.jwtSecret, a.disableAuth) {
		return
	}
	plan, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID)
	if !ok {
		return
	}
	if plan.Status == crisis.PlanStatusResolved {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "crisis plan is resolved; reopen it before executing actions"})
		return
	}
	if ticket == "" {
		ticket = plan.ChangeTicket
	}
	filter := map[string]bool{}
	for _, raw := range body.ActionIDs {
		if id := strings.TrimSpace(raw); id != "" {
			if len(filter) >= 100 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action_ids must contain at most 100 entries"})
				return
			}
			filter[id] = true
		}
	}
	actor := auditActor(r)
	resp := crisisExecuteResponse{PlanID: planID, DryRun: dryRun, Results: []crisisExecuteResult{}}
	for _, action := range plan.Actions {
		if len(filter) > 0 && !filter[action.ActionID] {
			continue
		}
		if action.Automation != crisis.AutomationAuto {
			if len(filter) > 0 {
				resp.Skipped++
				resp.Results = append(resp.Results, crisisExecuteResult{
					ActionID: action.ActionID, FindingID: action.FindingID,
					Status: "skipped", Reason: "action is not automatic (" + action.Automation + ")",
				})
			}
			continue
		}
		if action.CommandID != "" && (action.Status == crisis.ActionStatusInProgress || action.Status == crisis.ActionStatusDone) {
			resp.Skipped++
			resp.Results = append(resp.Results, crisisExecuteResult{
				ActionID: action.ActionID, FindingID: action.FindingID,
				Status: "skipped", CommandID: action.CommandID, Reason: "action already has a migration command",
			})
			continue
		}
		resp.Attempted++
		var cmd *pb.MigrationCommand
		var status int
		var reason string
		if action.RecipeID != "" {
			cmd, status, reason = a.enqueueRecipeCommand(r.Context(), action, dryRun, ticket, actor)
		} else {
			suggestion, err := a.store.GetSuggestionByFinding(r.Context(), action.FindingID)
			if err != nil {
				reason = "remediation suggestion not found"
				if !errors.Is(err, pgx.ErrNoRows) && !errors.Is(err, store.ErrSuggestionNotFound) {
					writeError(w, err)
					return
				}
				if _, uerr := a.store.UpdateCrisisAction(r.Context(), tenant, planID, action.ActionID, crisis.ActionStatusBlocked, "", "", reason); uerr != nil {
					writeError(w, uerr)
					return
				}
				resp.Blocked++
				resp.Results = append(resp.Results, crisisExecuteResult{
					ActionID: action.ActionID, FindingID: action.FindingID,
					Status: crisis.ActionStatusBlocked, HTTPStatus: http.StatusConflict, Reason: reason,
				})
				continue
			}
			cmd, status, reason = a.enqueueSuggestionCommand(r.Context(), suggestion, action.Service, &dryRun, ticket, "manual", actor)
		}
		if cmd == nil {
			if _, uerr := a.store.UpdateCrisisAction(r.Context(), tenant, planID, action.ActionID, crisis.ActionStatusBlocked, "", "", reason); uerr != nil {
				writeError(w, uerr)
				return
			}
			resp.Blocked++
			resp.Results = append(resp.Results, crisisExecuteResult{
				ActionID: action.ActionID, FindingID: action.FindingID,
				Status: crisis.ActionStatusBlocked, HTTPStatus: status, Reason: reason,
			})
			continue
		}
		if _, uerr := a.store.UpdateCrisisAction(r.Context(), tenant, planID, action.ActionID, crisis.ActionStatusInProgress, cmd.CommandId, "", ""); uerr != nil {
			writeError(w, uerr)
			return
		}
		resp.Enqueued++
		resp.Results = append(resp.Results, crisisExecuteResult{
			ActionID: action.ActionID, FindingID: action.FindingID,
			Status: "enqueued", CommandID: cmd.CommandId,
		})
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_PLAN_EXECUTE",
		Details: fmt.Sprintf("plan_id=%s scenario=%s dry_run=%t attempted=%d enqueued=%d blocked=%d skipped=%d",
			planID, plan.ScenarioID, dryRun, resp.Attempted, resp.Enqueued, resp.Blocked, resp.Skipped),
	})
	writeJSON(w, http.StatusOK, resp)
}

type crisisCaseResult struct {
	CaseID          string   `json:"case_id"`
	BusinessService string   `json:"business_service"`
	Priority        string   `json:"priority"`
	ActionCount     int      `json:"action_count"`
	FindingCount    int      `json:"finding_count"`
	ActionIDs       []string `json:"action_ids"`
}

type crisisCasesResponse struct {
	PlanID        string             `json:"plan_id"`
	Created       int                `json:"created"`
	ActionsLinked int                `json:"actions_linked"`
	Cases         []crisisCaseResult `json:"cases"`
}

func crisisCasePriority(actions []crisis.Action) string {
	best := "P3"
	for _, a := range actions {
		switch a.PriorityLevel {
		case "P0":
			best = "P0"
		case "P1":
			if best != "P0" {
				best = "P1"
			}
		case "P2":
			if best != "P0" && best != "P1" {
				best = "P2"
			}
		}
	}
	switch best {
	case "P0":
		return "critical"
	case "P1":
		return "high"
	case "P2":
		return "medium"
	default:
		return "low"
	}
}

func crisisTruncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

func buildCrisisCaseSummary(plan *crisis.Plan, service string, actions []crisis.Action) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Crisis plan %s — %s\n", plan.PlanID, plan.Title)
	fmt.Fprintf(&b, "Scenario: %s (%s, urgency %s)\n", plan.Scenario.Name, plan.Scenario.Severity, plan.Scenario.Urgency)
	fmt.Fprintf(&b, "Business service: %s\nActions: %d\n", service, len(actions))
	owners := map[string]bool{}
	for _, a := range actions {
		if a.Owner != "" {
			owners[a.Owner] = true
		}
	}
	if len(owners) > 0 {
		list := make([]string, 0, len(owners))
		for o := range owners {
			list = append(list, o)
		}
		sort.Strings(list)
		fmt.Fprintf(&b, "Owners: %s\n", strings.Join(list, ", "))
	}
	for _, a := range actions {
		line := fmt.Sprintf("- [%s] %s %s: %s -> %s (%s) %s\n",
			a.PriorityLevel, a.HostUUID, a.Algorithm, a.Title, a.TargetAlgorithm, a.Automation, a.AutomationReason)
		if b.Len()+len(line) > 1900 {
			b.WriteString("- ... additional actions truncated\n")
			break
		}
		b.WriteString(line)
	}
	return crisisTruncateRunes(b.String(), 2000)
}

func (a *API) crisisPlanCases(w http.ResponseWriter, r *http.Request, tenant, planID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		BusinessServices []string `json:"business_services"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
	}
	if len(body.BusinessServices) > 100 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "business_services must contain at most 100 entries"})
		return
	}
	serviceFilter := map[string]bool{}
	for _, raw := range body.BusinessServices {
		if svc := strings.TrimSpace(raw); svc != "" {
			serviceFilter[svc] = true
		}
	}
	plan, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID)
	if !ok {
		return
	}
	if plan.Status == crisis.PlanStatusResolved {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "crisis plan is resolved; reopen it before creating cases"})
		return
	}
	grouped := map[string][]crisis.Action{}
	for _, action := range plan.Actions {
		if action.Automation == crisis.AutomationAuto {
			continue
		}
		if action.Status == crisis.ActionStatusDone || action.Status == crisis.ActionStatusDismissed || action.CaseID != "" {
			continue
		}
		if len(serviceFilter) > 0 && !serviceFilter[action.BusinessService] {
			continue
		}
		grouped[action.BusinessService] = append(grouped[action.BusinessService], action)
	}
	services := make([]string, 0, len(grouped))
	for svc := range grouped {
		services = append(services, svc)
	}
	sort.Slice(services, func(i, j int) bool {
		ai, aj := grouped[services[i]], grouped[services[j]]
		if len(ai) != len(aj) {
			return len(ai) > len(aj)
		}
		return services[i] < services[j]
	})
	actor := auditActor(r)
	resp := crisisCasesResponse{PlanID: planID, Cases: []crisisCaseResult{}}
	const maxFindingsPerCase = 50
	for _, service := range services {
		actions := grouped[service]
		for start := 0; start < len(actions); start += maxFindingsPerCase {
			end := start + maxFindingsPerCase
			if end > len(actions) {
				end = len(actions)
			}
			chunk := actions[start:end]
			findingIDs := make([]string, 0, len(chunk))
			actionIDs := make([]string, 0, len(chunk))
			seenFinding := map[string]bool{}
			for _, action := range chunk {
				actionIDs = append(actionIDs, action.ActionID)
				if action.FindingID != "" && !seenFinding[action.FindingID] {
					seenFinding[action.FindingID] = true
					findingIDs = append(findingIDs, action.FindingID)
				}
			}
			priority := crisisCasePriority(chunk)
			title := fmt.Sprintf("Crisis: %s — %s", plan.Title, service)
			if len(actions) > maxFindingsPerCase {
				part := start/maxFindingsPerCase + 1
				parts := (len(actions) + maxFindingsPerCase - 1) / maxFindingsPerCase
				title = fmt.Sprintf("Crisis: %s — %s (%d/%d)", plan.Title, service, part, parts)
			}
			title = crisisTruncateRunes(title, 200)
			created, err := a.store.CreateSOCCase(r.Context(), &store.SOCCase{
				TenantID:   tenant,
				Title:      title,
				Summary:    buildCrisisCaseSummary(plan, service, chunk),
				Status:     "new",
				Priority:   priority,
				Queue:      "incident",
				FindingIDs: findingIDs,
				CreatedBy:  actor,
				UpdatedBy:  actor,
			})
			if err != nil {
				writeError(w, err)
				return
			}
			for _, action := range chunk {
				if _, uerr := a.store.UpdateCrisisAction(r.Context(), tenant, planID, action.ActionID, crisis.ActionStatusInProgress, "", created.CaseID, ""); uerr != nil {
					writeError(w, uerr)
					return
				}
				resp.ActionsLinked++
			}
			resp.Created++
			resp.Cases = append(resp.Cases, crisisCaseResult{
				CaseID: created.CaseID, BusinessService: service, Priority: priority,
				ActionCount: len(chunk), FindingCount: len(findingIDs), ActionIDs: actionIDs,
			})
		}
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_PLAN_CASES_CREATE",
		Details:  fmt.Sprintf("plan_id=%s cases=%d actions=%d", planID, resp.Created, resp.ActionsLinked),
	})
	writeJSON(w, http.StatusOK, resp)
}
