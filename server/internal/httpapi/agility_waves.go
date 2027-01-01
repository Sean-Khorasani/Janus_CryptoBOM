package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/janus-cbom/janus/server/internal/agility"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/waveplan"
)

// POST /api/agility/exercise — dry-run agility exercise (WP-023).
// Computes scorecards for all hosts and runs RunExercise against them.
// Requires operator or admin role (enforced at route registration).
func (a *API) agilityExercise(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// Fetch findings for all hosts in the caller's tenant (WP-020), same as the scorecard.
	params := store.QueryParams{Limit: 5000, TenantID: TenantFromContext(r.Context())}
	findings, _, err := a.store.FindingsPaginated(r.Context(), params)
	if err != nil {
		writeError(w, err)
		return
	}

	// Group by host_uuid and compute per-host scorecards.
	hostFindings := map[string][]store.Finding{}
	for _, f := range findings {
		hostFindings[f.HostUUID] = append(hostFindings[f.HostUUID], f)
	}
	scorecards := make([]agility.Scorecard, 0, len(hostFindings))
	for host, hf := range hostFindings {
		scorecards = append(scorecards, agility.ComputeScorecard(host, hf, 0, 0, nil))
	}

	report := agility.RunExercise(scorecards)

	// Per-adapter negotiation harness (WP-023): evaluate the migration adapters
	// against the active profile's PQC targets. Targets may be overridden via
	// ?targets=a,b,c; otherwise they come from the active policy profile.
	targets := parseTargets(r.URL.Query().Get("targets"))
	if len(targets) == 0 && a.engine != nil {
		prof := a.activeProfileForTenant(r.Context())
		if prof.PreferredKEM != "" {
			targets = append(targets, prof.PreferredKEM)
		}
		if prof.PreferredSignature != "" {
			targets = append(targets, prof.PreferredSignature)
		}
	}
	negotiation := agility.RunNegotiationHarness(targets)

	// Persist per-host agility metric snapshots so the agility_metrics table
	// reflects each exercise run (it was previously never written). host_uuid
	// carries a foreign key to assets, so we record one row per real host.
	fleet := agility.ComputeFleetScorecard(scorecards)
	fleetTTSA := agility.EstimateTTSADays(fleet, negotiation)
	for _, sc := range scorecards {
		hostTTSA := agility.EstimateTTSADays(sc, negotiation)
		_ = a.store.UpsertAgilityMetrics(r.Context(), &store.AgilityMetrics{
			HostUUID:            sc.HostUUID,
			MeasurementDate:     report.RunAt,
			TTSADays:            &hostTTSA,
			HardcodeIndex:       sc.HardcodeIndex,
			NegotiationCoverage: sc.NegotiationCoverage,
			BlastRadiusScore:    sc.BlastRadiusScore,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"exercise":            report,
		"negotiation":         negotiation,
		"estimated_ttsa_days": fleetTTSA,
	})
}

// parseTargets splits a comma-separated target list, trimming blanks.
func parseTargets(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// GET /api/agility/scorecard
// Query params: host_uuid (optional) — omit for fleet-wide view.
func (a *API) agilityScorecard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	hostUUID := r.URL.Query().Get("host_uuid")

	// Fetch findings from DB, scoped to the caller's tenant (WP-020). With a host_uuid
	// filter the tenant clause also blocks reading another tenant's host by guessing its UUID.
	params := store.QueryParams{Limit: 5000, HostUUID: hostUUID, TenantID: TenantFromContext(r.Context())}
	findings, _, err := a.store.FindingsPaginated(r.Context(), params)
	if err != nil {
		writeError(w, err)
		return
	}

	if hostUUID != "" {
		// Per-host scorecard.
		sc := agility.ComputeScorecard(hostUUID, findings, 0, 0, nil)
		writeJSON(w, http.StatusOK, sc)
		return
	}

	// Fleet-wide: group by host_uuid, compute per-host, then aggregate.
	hostFindings := map[string][]store.Finding{}
	for _, f := range findings {
		hostFindings[f.HostUUID] = append(hostFindings[f.HostUUID], f)
	}
	scorecards := make([]agility.Scorecard, 0, len(hostFindings))
	for host, hf := range hostFindings {
		scorecards = append(scorecards, agility.ComputeScorecard(host, hf, 0, 0, nil))
	}
	fleet := agility.ComputeFleetScorecard(scorecards)
	writeJSON(w, http.StatusOK, map[string]any{
		"fleet":            fleet,
		"hosts":            scorecards,
		"top_blast_radius": agility.TopBlastRadiusAlgorithms(fleet, 5),
	})
}

// GET  /api/waves        — list all wave plans
// POST /api/waves        — create a wave plan
func (a *API) wavePlans(w http.ResponseWriter, r *http.Request) {
	planner := waveplan.New(a.store, TenantFromContext(r.Context()))
	switch r.Method {
	case http.MethodGet:
		plans, err := planner.List(r.Context())
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"plans":     plans,
			"checklist": waveplan.ReadinessChecklist(),
		})
	case http.MethodPost:
		var plan store.WavePlan
		if err := json.NewDecoder(r.Body).Decode(&plan); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		username, _ := r.Context().Value(UserContextKey).(string)
		if username == "" {
			username = "admin"
		}
		if err := planner.Create(r.Context(), &plan, username); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: username,
			Action:   "WAVE_PLAN_CREATE",
			Details:  "plan_id=" + plan.PlanID + " name=" + plan.Name,
		})
		writeJSON(w, http.StatusCreated, plan)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// PUT    /api/waves/{id}  — update wave plan status
// DELETE /api/waves/{id}  — delete a wave plan
func (a *API) wavePlanByID(w http.ResponseWriter, r *http.Request) {
	rawPath := strings.TrimPrefix(r.URL.Path, "/api/waves/")
	if rawPath == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "plan_id is required"})
		return
	}
	planner := waveplan.New(a.store, TenantFromContext(r.Context()))

	// Wave rollback campaigns and canary promotion/rollback evaluation (JT-047).
	if strings.HasSuffix(rawPath, "/rollback") {
		planID := strings.TrimSuffix(rawPath, "/rollback")
		if planID == "" || strings.Contains(planID, "/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "wave plan not found"})
			return
		}
		a.waveRollback(w, r, planner, planID)
		return
	}
	if strings.HasSuffix(rawPath, "/canary/evaluate") {
		planID := strings.TrimSuffix(rawPath, "/canary/evaluate")
		if planID == "" || strings.Contains(planID, "/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "wave plan not found"})
			return
		}
		a.waveCanaryEvaluate(w, r, planner, planID)
		return
	}
	planID := rawPath

	// GET /api/waves/graph — dependency graph + budget rollup (WP-022).
	if planID == "graph" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		graph, err := planner.Graph(r.Context())
		if err != nil {
			writeError(w, err)
			return
		}
		budget, err := planner.Budget(r.Context())
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"graph":  graph,
			"budget": budget,
		})
		return
	}

	username, _ := r.Context().Value(UserContextKey).(string)
	if username == "" {
		username = "admin"
	}

	switch r.Method {
	case http.MethodPut:
		var body struct {
			Status string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		if err := planner.UpdateStatus(r.Context(), planID, body.Status); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: username,
			Action:   "WAVE_PLAN_STATUS",
			Details:  "plan_id=" + planID + " status=" + body.Status,
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": body.Status, "plan_id": planID})
	case http.MethodDelete:
		if err := planner.Delete(r.Context(), planID); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: username,
			Action:   "WAVE_PLAN_DELETE",
			Details:  "plan_id=" + planID,
		})
		writeJSON(w, http.StatusNoContent, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// waveRollback handles POST /api/waves/{plan_id}/rollback: an operator/admin
// rollback campaign that moves an active or completed wave to the terminal
// rolled_back state with actor, timestamp and optional reason.
func (a *API) waveRollback(w http.ResponseWriter, r *http.Request, planner *waveplan.Planner, planID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
	}
	actor := auditActor(r)
	plan, err := planner.Rollback(r.Context(), planID, actor, body.Reason)
	if err != nil {
		switch {
		case errors.Is(err, waveplan.ErrPlanNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		case strings.Contains(err.Error(), "cannot roll back"):
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		default:
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		}
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "WAVE_PLAN_ROLLBACK",
		Details:  fmt.Sprintf("plan_id=%s status=%s actor=%s reason=%s", plan.PlanID, plan.Status, actor, plan.RollbackReason),
	})
	writeJSON(w, http.StatusOK, plan)
}

// waveCanaryEvaluate handles POST /api/waves/{plan_id}/canary/evaluate:
// promotes an active wave to completed when every canary target's latest
// non-dry-run migration succeeded, automatically rolls the wave back (and
// blocks dependents) when any canary target failed or is rolling back, or
// reports pending while migrations are still outstanding.
func (a *API) waveCanaryEvaluate(w http.ResponseWriter, r *http.Request, planner *waveplan.Planner, planID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	actor := auditActor(r)
	ev, err := planner.EvaluateCanary(r.Context(), planID, actor)
	if err != nil {
		switch {
		case errors.Is(err, waveplan.ErrPlanNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		case strings.Contains(err.Error(), "requires an active wave plan"), strings.Contains(err.Error(), "no canary targets"):
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		default:
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		}
		return
	}
	switch ev.Decision {
	case "promoted":
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "WAVE_PLAN_CANARY_PROMOTE",
			Details:  fmt.Sprintf("plan_id=%s canary_targets=%d status=completed decision=promoted", ev.PlanID, ev.CanaryTargetCount),
		})
	case "rolled_back":
		failed := make([]string, 0, ev.FailedCount)
		for _, t := range ev.Targets {
			if t.State == "failed" || t.State == "rolling_back" {
				failed = append(failed, t.HostUUID)
			}
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "WAVE_PLAN_CANARY_ROLLBACK",
			Details:  fmt.Sprintf("plan_id=%s failed_targets=%s status=rolled_back decision=rolled_back reason=%s", ev.PlanID, strings.Join(failed, ","), ev.Reason),
		})
	}
	writeJSON(w, http.StatusOK, ev)
}
