package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/waveplan"
)

func verifyMigrationStateLabel(state int32) string {
	switch state {
	case int32(pb.MigrationStatePending):
		return "pending"
	case int32(pb.MigrationStateLocked):
		return "locked"
	case int32(pb.MigrationStateApplying):
		return "applying"
	case int32(pb.MigrationStateValidating):
		return "validating"
	case int32(pb.MigrationStateRollingBack):
		return "rolling_back"
	case int32(pb.MigrationStateSucceeded):
		return "succeeded"
	case int32(pb.MigrationStateFailed):
		return "failed"
	default:
		return "unspecified"
	}
}

func findingVerificationState(f store.Finding, found bool) (closed bool, status string) {
	if !found {
		return true, "missing"
	}
	status = strings.ToLower(strings.TrimSpace(f.Status))
	if status == "" {
		status = "open"
	}
	switch status {
	case "remediated", "resolved":
		return true, status
	default:
		return false, status
	}
}

type crisisVerifyResult struct {
	ActionID         string                 `json:"action_id"`
	FindingID        string                 `json:"finding_id"`
	PreviousStatus   string                 `json:"previous_status"`
	Status           string                 `json:"status"`
	Outcome          string                 `json:"outcome"`
	FindingStatus    string                 `json:"finding_status,omitempty"`
	CommandID        string                 `json:"command_id,omitempty"`
	CommandState     string                 `json:"command_state,omitempty"`
	ObservedTLS      *pb.NetworkObservation `json:"observed_tls,omitempty"`
	TLSRisk          string                 `json:"tls_risk,omitempty"`
	CanaryWavePlanID string                 `json:"canary_wave_plan_id,omitempty"`
	CanaryDecision   string                 `json:"canary_decision,omitempty"`
	CanaryRisk       string                 `json:"canary_risk,omitempty"`
	Note             string                 `json:"note,omitempty"`
}

type crisisCanarySignal struct {
	PlanID   string
	Decision string
	Risk     string
}

func crisisCanarySignalRank(sig *crisisCanarySignal) int {
	if sig == nil {
		return 0
	}
	if sig.Risk != "" {
		return 3
	}
	if sig.Decision == waveplan.CanaryDecisionPromoted {
		return 2
	}
	return 1
}

// crisisCanarySignals correlates tenant wave-plan canary cohorts with target
// hosts. Rolled-back canary waves produce a blocking risk for their canary
// targets; promoted waves and pending evaluated waves are attached as
// positive/in-progress evidence.
func crisisCanarySignals(plans []store.WavePlan) map[string]*crisisCanarySignal {
	out := map[string]*crisisCanarySignal{}
	for _, plan := range plans {
		decision := strings.TrimSpace(plan.CanaryDecision)
		var sig *crisisCanarySignal
		switch {
		case plan.Status == waveplan.StatusRolledBack || decision == waveplan.CanaryDecisionAutoRolledBack:
			d := decision
			if d == "" {
				d = waveplan.StatusRolledBack
			}
			risk := fmt.Sprintf("canary wave plan %s rolled back (%s)", plan.PlanID, d)
			if reason := strings.TrimSpace(plan.RollbackReason); reason != "" {
				risk += ": " + reason
			}
			sig = &crisisCanarySignal{PlanID: plan.PlanID, Decision: d, Risk: risk}
		case plan.Status == waveplan.StatusCompleted && decision == waveplan.CanaryDecisionPromoted:
			sig = &crisisCanarySignal{PlanID: plan.PlanID, Decision: decision}
		case plan.Status == waveplan.StatusActive && plan.CanaryEvaluatedAt != nil:
			sig = &crisisCanarySignal{PlanID: plan.PlanID, Decision: "pending"}
		default:
			continue
		}
		seen := map[string]bool{}
		for _, rawHost := range plan.CanaryTargets {
			host := strings.TrimSpace(rawHost)
			if host == "" || seen[host] {
				continue
			}
			seen[host] = true
			if existing := out[host]; existing == nil || crisisCanarySignalRank(sig) > crisisCanarySignalRank(existing) {
				copy := *sig
				out[host] = &copy
			}
		}
	}
	return out
}

func crisisCombinedRisk(parts ...string) string {
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range parts {
		part := strings.TrimSpace(raw)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return strings.Join(out, "; ")
}

// crisisObservedTLSRisk correlates the agent's post-migration TLS handshake
// observation with the crisis scenario's affected algorithms. It returns a
// non-empty reason when the observed handshake still negotiates a denied
// protocol/cipher/key-exchange/signature or is cleartext.
func crisisObservedTLSRisk(plan *crisis.Plan, mig *store.Migration) string {
	if plan == nil || mig == nil || mig.ObservedTLS == nil {
		return ""
	}
	obs := mig.ObservedTLS
	if obs.Cleartext {
		return "post-migration TLS probe observed cleartext instead of TLS"
	}
	candidates := []struct{ label, value string }{
		{"protocol", obs.TlsVersion},
		{"cipher", obs.CipherSuite},
		{"named_group", obs.NamedGroup},
		{"signature", obs.SignatureAlgorithm},
	}
	for _, candidate := range candidates {
		value := strings.TrimSpace(candidate.value)
		if value == "" {
			continue
		}
		if policy.DeniedByPattern(value, plan.Scenario.AffectedAlgorithms) {
			return fmt.Sprintf("post-migration TLS handshake still presents %s=%s", candidate.label, value)
		}
	}
	return ""
}

type crisisVerifyResponse struct {
	PlanID       string               `json:"plan_id"`
	VerifiedAt   time.Time            `json:"verified_at"`
	VerifiedBy   string               `json:"verified_by,omitempty"`
	Checked      int                  `json:"checked"`
	Verified     int                  `json:"verified"`
	Blocked      int                  `json:"blocked"`
	InProgress   int                  `json:"in_progress"`
	Reopened     int                  `json:"reopened"`
	Open         int                  `json:"open"`
	Dismissed    int                  `json:"dismissed"`
	AutoResolved bool                 `json:"auto_resolved"`
	PlanStatus   string               `json:"plan_status"`
	Results      []crisisVerifyResult `json:"results"`
	Plan         *crisis.Plan         `json:"plan"`
}

var errCrisisPlanResolved = errors.New("crisis plan is resolved; reopen it before verifying")

func crisisVerifyAuditDetails(resp *crisisVerifyResponse) string {
	return fmt.Sprintf("plan_id=%s checked=%d verified=%d blocked=%d in_progress=%d reopened=%d open=%d dismissed=%d auto_resolved=%t",
		resp.PlanID, resp.Checked, resp.Verified, resp.Blocked, resp.InProgress, resp.Reopened, resp.Open, resp.Dismissed, resp.AutoResolved)
}

// verifyCrisisPlan re-checks tenant findings and linked migration command
// states, updates each action's verification status/note and auto-resolves the
// plan once every action is done or dismissed. It is shared by the HTTP handler
// and the background verification worker.
func (a *API) verifyCrisisPlan(ctx context.Context, tenant, planID, actor string) (*crisisVerifyResponse, error) {
	plan, err := a.store.GetCrisisPlan(ctx, tenant, planID)
	if err != nil {
		return nil, err
	}
	if plan.Status == crisis.PlanStatusResolved {
		return nil, errCrisisPlanResolved
	}
	findings, err := a.loadCrisisFindings(ctx, tenant)
	if err != nil {
		return nil, err
	}
	findingsByID := make(map[string]store.Finding, len(findings))
	for _, f := range findings {
		findingsByID[f.FindingID] = f
	}
	wavePlans, err := a.store.GetWavePlans(ctx, tenant)
	if err != nil {
		return nil, err
	}
	canaryByHost := crisisCanarySignals(wavePlans)
	now := time.Now().UTC()
	resp := crisisVerifyResponse{
		PlanID: planID, VerifiedAt: now, VerifiedBy: actor,
		Results: []crisisVerifyResult{},
	}
	for i := range plan.Actions {
		action := plan.Actions[i]
		result := crisisVerifyResult{
			ActionID: action.ActionID, FindingID: action.FindingID,
			PreviousStatus: action.Status, Status: action.Status, CommandID: action.CommandID,
		}
		finding, found := findingsByID[action.FindingID]
		closed, findingStatus := findingVerificationState(finding, found)
		result.FindingStatus = findingStatus
		resp.Checked++
		canaryRisk := ""
		canaryPromotedPlan := ""
		if sig := canaryByHost[action.HostUUID]; sig != nil {
			result.CanaryWavePlanID = sig.PlanID
			result.CanaryDecision = sig.Decision
			result.CanaryRisk = sig.Risk
			canaryRisk = sig.Risk
			if sig.Risk == "" && sig.Decision == waveplan.CanaryDecisionPromoted {
				canaryPromotedPlan = sig.PlanID
			}
		}

		if action.Status == crisis.ActionStatusDismissed {
			result.Outcome = "dismissed"
			result.Note = action.VerificationNote
			resp.Dismissed++
			resp.Results = append(resp.Results, result)
			continue
		}

		newStatus := action.Status
		lastError := action.LastError
		note := ""
		outcome := ""

		switch {
		case action.Status == crisis.ActionStatusDone && !closed:
			// Regression: an action previously verified closed is still open on
			// re-scan; reopen it for follow-up.
			newStatus = crisis.ActionStatusOpen
			lastError = ""
			note = fmt.Sprintf("finding %s is still %s; action reopened", action.FindingID, findingStatus)
			outcome = "reopened"
			resp.Reopened++
		case closed:
			newStatus = crisis.ActionStatusDone
			lastError = ""
			if found {
				note = fmt.Sprintf("finding %s is %s", action.FindingID, findingStatus)
			} else {
				note = fmt.Sprintf("finding %s no longer reported by scans", action.FindingID)
			}
			tlsRisk := ""
			if action.CommandID != "" {
				mig, merr := a.store.GetMigrationByCommandID(ctx, tenant, action.CommandID)
				if merr == nil {
					stateName := verifyMigrationStateLabel(mig.State)
					result.CommandState = stateName
					result.ObservedTLS = mig.ObservedTLS
					tlsRisk = crisisObservedTLSRisk(plan, mig)
					result.TLSRisk = tlsRisk
					switch mig.State {
					case int32(pb.MigrationStateSucceeded):
						note += fmt.Sprintf("; migration %s succeeded", action.CommandID)
					case int32(pb.MigrationStateFailed), int32(pb.MigrationStateRollingBack):
						note += fmt.Sprintf("; prior migration %s %s", action.CommandID, stateName)
						if strings.TrimSpace(mig.LastError) != "" {
							note += ": " + crisisTruncateRunes(strings.TrimSpace(mig.LastError), 200)
						}
					}
				} else if !errors.Is(merr, pgx.ErrNoRows) {
					return nil, merr
				} else {
					result.CommandState = "missing"
					note += fmt.Sprintf("; migration %s not found", action.CommandID)
				}
			}
			combinedRisk := crisisCombinedRisk(tlsRisk, canaryRisk)
			if combinedRisk != "" {
				newStatus = crisis.ActionStatusBlocked
				lastError = crisisTruncateRunes(combinedRisk, 500)
				note += "; " + combinedRisk + "; action blocked pending correction"
				outcome = "blocked"
				resp.Blocked++
			} else {
				if canaryPromotedPlan != "" {
					note += fmt.Sprintf("; canary wave plan %s promoted", canaryPromotedPlan)
				}
				outcome = "verified"
				resp.Verified++
			}
		case action.CommandID != "":
			mig, merr := a.store.GetMigrationByCommandID(ctx, tenant, action.CommandID)
			if errors.Is(merr, pgx.ErrNoRows) {
				result.CommandState = "missing"
				note = fmt.Sprintf("migration %s not found; finding %s is still %s", action.CommandID, action.FindingID, findingStatus)
				outcome = "open"
				resp.Open++
			} else if merr != nil {
				return nil, merr
			} else {
				result.CommandState = verifyMigrationStateLabel(mig.State)
				result.ObservedTLS = mig.ObservedTLS
				tlsRisk := crisisObservedTLSRisk(plan, mig)
				result.TLSRisk = tlsRisk
				switch mig.State {
				case int32(pb.MigrationStateFailed), int32(pb.MigrationStateRollingBack):
					newStatus = crisis.ActionStatusBlocked
					label := verifyMigrationStateLabel(mig.State)
					errDetail := strings.TrimSpace(mig.LastError)
					if errDetail == "" {
						errDetail = "no error detail reported"
					}
					lastError = crisisTruncateRunes(fmt.Sprintf("migration %s %s: %s", action.CommandID, label, errDetail), 500)
					note = fmt.Sprintf("linked migration %s %s; finding %s is still %s", action.CommandID, label, action.FindingID, findingStatus)
					if canaryRisk != "" {
						lastError = crisisTruncateRunes(lastError+"; "+canaryRisk, 500)
						note += "; " + canaryRisk
					}
					outcome = "blocked"
					resp.Blocked++
				case int32(pb.MigrationStateSucceeded):
					combinedRisk := crisisCombinedRisk(tlsRisk, canaryRisk)
					if combinedRisk != "" {
						newStatus = crisis.ActionStatusBlocked
						lastError = crisisTruncateRunes(combinedRisk, 500)
						note = fmt.Sprintf("migration %s succeeded but %s; finding %s is still %s", action.CommandID, combinedRisk, action.FindingID, findingStatus)
						outcome = "blocked"
						resp.Blocked++
					} else {
						newStatus = crisis.ActionStatusInProgress
						lastError = ""
						if mig.DryRun {
							note = fmt.Sprintf("dry-run migration %s succeeded; execute an active command and re-scan (finding %s still %s)", action.CommandID, action.FindingID, findingStatus)
						} else {
							note = fmt.Sprintf("migration %s succeeded but finding %s is still %s; re-scan required", action.CommandID, action.FindingID, findingStatus)
						}
						if canaryPromotedPlan != "" {
							note += fmt.Sprintf("; canary wave plan %s promoted", canaryPromotedPlan)
						}
						outcome = "in_progress"
						resp.InProgress++
					}
				default:
					if canaryRisk != "" {
						newStatus = crisis.ActionStatusBlocked
						lastError = crisisTruncateRunes(canaryRisk, 500)
						note = fmt.Sprintf("migration %s is %s; finding %s is still %s; %s; action blocked pending canary correction", action.CommandID, result.CommandState, action.FindingID, findingStatus, canaryRisk)
						outcome = "blocked"
						resp.Blocked++
					} else {
						newStatus = crisis.ActionStatusInProgress
						lastError = ""
						note = fmt.Sprintf("migration %s is %s; finding %s is still %s", action.CommandID, result.CommandState, action.FindingID, findingStatus)
						outcome = "in_progress"
						resp.InProgress++
					}
				}
			}
		default:
			note = fmt.Sprintf("finding %s is still %s", action.FindingID, findingStatus)
			if canaryRisk != "" {
				newStatus = crisis.ActionStatusBlocked
				lastError = crisisTruncateRunes(canaryRisk, 500)
				note += "; " + canaryRisk + "; action blocked pending canary correction"
				outcome = "blocked"
				resp.Blocked++
			} else {
				switch action.Status {
				case crisis.ActionStatusBlocked:
					if action.LastError != "" {
						note += "; " + action.LastError
					}
					outcome = "blocked"
					resp.Blocked++
				case crisis.ActionStatusInProgress:
					outcome = "in_progress"
					resp.InProgress++
				default:
					outcome = "open"
					resp.Open++
				}
			}
		}

		updated, uerr := a.store.UpdateCrisisActionVerification(ctx, tenant, planID, action.ActionID, newStatus, lastError, crisisTruncateRunes(note, 500), actor, now)
		if uerr != nil {
			return nil, uerr
		}
		result.Status = updated.Status
		result.Outcome = outcome
		result.Note = updated.VerificationNote
		resp.Results = append(resp.Results, result)
	}

	allClosed := len(plan.Actions) > 0
	for _, result := range resp.Results {
		if result.Status != crisis.ActionStatusDone && result.Status != crisis.ActionStatusDismissed {
			allClosed = false
			break
		}
	}
	if allClosed && plan.Status != crisis.PlanStatusResolved {
		updatedPlan, uerr := a.store.UpdateCrisisPlanStatus(ctx, tenant, planID, crisis.PlanStatusResolved, now)
		if uerr != nil {
			return nil, uerr
		}
		plan = updatedPlan
		resp.AutoResolved = true
	} else {
		refreshed, ferr := a.store.GetCrisisPlan(ctx, tenant, planID)
		if ferr != nil {
			return nil, ferr
		}
		plan = refreshed
	}
	resp.PlanStatus = plan.Status
	a.enrichCrisisPlanSLA(ctx, tenant, plan, now)
	resp.Plan = plan
	return &resp, nil
}

// crisisPlanVerify handles POST /api/crisis/plans/{plan_id}/verify.
func (a *API) crisisPlanVerify(w http.ResponseWriter, r *http.Request, tenant, planID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	actor := auditActor(r)
	resp, err := a.verifyCrisisPlan(r.Context(), tenant, planID, actor)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis plan not found"})
			return
		}
		if errors.Is(err, errCrisisPlanResolved) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_PLAN_VERIFY",
		Details:  crisisVerifyAuditDetails(resp),
	})
	writeJSON(w, http.StatusOK, resp)
}

// VerifyDueCrisisPlans re-verifies open crisis plans whose actions have not
// been verified within maxAge. Each plan is verified under its own tenant and
// audited as CRISIS_PLAN_VERIFY with actor crisis-verifier. Returns the number
// of plans verified.
func (a *API) VerifyDueCrisisPlans(ctx context.Context, maxAge time.Duration) (int, error) {
	if maxAge <= 0 {
		maxAge = 5 * time.Minute
	}
	refs, err := a.store.ListCrisisPlansDueVerification(ctx, time.Now().UTC().Add(-maxAge))
	if err != nil {
		return 0, err
	}
	verified := 0
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return verified, err
		}
		resp, verr := a.verifyCrisisPlan(ctx, ref.TenantID, ref.PlanID, "crisis-verifier")
		if verr != nil {
			if errors.Is(verr, pgx.ErrNoRows) || errors.Is(verr, errCrisisPlanResolved) {
				continue
			}
			slog.Warn("crisis plan verification failed", "tenant", ref.TenantID, "plan_id", ref.PlanID, "error", verr)
			continue
		}
		insertAuditFor(ctx, a.store, &store.AuditLog{
			TenantID: ref.TenantID, Username: "crisis-verifier", Action: "CRISIS_PLAN_VERIFY",
			Details: crisisVerifyAuditDetails(resp),
		})
		verified++
	}
	return verified, nil
}

// RunCrisisVerifyWorker periodically re-verifies open crisis plans until ctx
// is cancelled.
func RunCrisisVerifyWorker(ctx context.Context, api *API, interval time.Duration) {
	if interval <= 0 {
		return
	}
	run := func() {
		runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if n, err := api.VerifyDueCrisisPlans(runCtx, interval); err != nil {
			if ctx.Err() == nil {
				slog.Warn("crisis verification worker failed", "error", err)
			}
		} else if n > 0 {
			slog.Info("re-verified due crisis plans", "count", n)
		}
	}
	run()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}
