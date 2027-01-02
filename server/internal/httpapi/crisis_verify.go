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
	ActionID       string                 `json:"action_id"`
	FindingID      string                 `json:"finding_id"`
	PreviousStatus string                 `json:"previous_status"`
	Status         string                 `json:"status"`
	Outcome        string                 `json:"outcome"`
	FindingStatus  string                 `json:"finding_status,omitempty"`
	CommandID      string                 `json:"command_id,omitempty"`
	CommandState   string                 `json:"command_state,omitempty"`
	ObservedTLS    *pb.NetworkObservation `json:"observed_tls,omitempty"`
	TLSRisk        string                 `json:"tls_risk,omitempty"`
	Note           string                 `json:"note,omitempty"`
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
			if tlsRisk != "" {
				newStatus = crisis.ActionStatusBlocked
				lastError = crisisTruncateRunes(tlsRisk, 500)
				note += "; " + tlsRisk + "; action blocked pending correction"
				outcome = "blocked"
				resp.Blocked++
			} else {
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
					outcome = "blocked"
					resp.Blocked++
				case int32(pb.MigrationStateSucceeded):
					if tlsRisk != "" {
						newStatus = crisis.ActionStatusBlocked
						lastError = crisisTruncateRunes(tlsRisk, 500)
						note = fmt.Sprintf("migration %s succeeded but %s; finding %s is still %s", action.CommandID, tlsRisk, action.FindingID, findingStatus)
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
						outcome = "in_progress"
						resp.InProgress++
					}
				default:
					newStatus = crisis.ActionStatusInProgress
					lastError = ""
					note = fmt.Sprintf("migration %s is %s; finding %s is still %s", action.CommandID, result.CommandState, action.FindingID, findingStatus)
					outcome = "in_progress"
					resp.InProgress++
				}
			}
		default:
			note = fmt.Sprintf("finding %s is still %s", action.FindingID, findingStatus)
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
