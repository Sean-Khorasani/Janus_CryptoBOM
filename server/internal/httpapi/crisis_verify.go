package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/pb"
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
	ActionID       string `json:"action_id"`
	FindingID      string `json:"finding_id"`
	PreviousStatus string `json:"previous_status"`
	Status         string `json:"status"`
	Outcome        string `json:"outcome"`
	FindingStatus  string `json:"finding_status,omitempty"`
	CommandID      string `json:"command_id,omitempty"`
	CommandState   string `json:"command_state,omitempty"`
	Note           string `json:"note,omitempty"`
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

// crisisPlanVerify handles POST /api/crisis/plans/{plan_id}/verify: it
// re-checks tenant findings and linked migration command states, updates each
// action's verification status/note and auto-resolves the plan once every
// action is done or dismissed.
func (a *API) crisisPlanVerify(w http.ResponseWriter, r *http.Request, tenant, planID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	plan, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID)
	if !ok {
		return
	}
	if plan.Status == crisis.PlanStatusResolved {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "crisis plan is resolved; reopen it before verifying"})
		return
	}
	findings, err := a.loadCrisisFindings(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	findingsByID := make(map[string]store.Finding, len(findings))
	for _, f := range findings {
		findingsByID[f.FindingID] = f
	}
	actor := auditActor(r)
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
			if action.CommandID != "" {
				mig, merr := a.store.GetMigrationByCommandID(r.Context(), tenant, action.CommandID)
				if merr == nil {
					stateName := verifyMigrationStateLabel(mig.State)
					result.CommandState = stateName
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
					writeError(w, merr)
					return
				} else {
					result.CommandState = "missing"
					note += fmt.Sprintf("; migration %s not found", action.CommandID)
				}
			}
			outcome = "verified"
			resp.Verified++
		case action.CommandID != "":
			mig, merr := a.store.GetMigrationByCommandID(r.Context(), tenant, action.CommandID)
			if errors.Is(merr, pgx.ErrNoRows) {
				result.CommandState = "missing"
				note = fmt.Sprintf("migration %s not found; finding %s is still %s", action.CommandID, action.FindingID, findingStatus)
				outcome = "open"
				resp.Open++
			} else if merr != nil {
				writeError(w, merr)
				return
			} else {
				result.CommandState = verifyMigrationStateLabel(mig.State)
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
					newStatus = crisis.ActionStatusInProgress
					lastError = ""
					if mig.DryRun {
						note = fmt.Sprintf("dry-run migration %s succeeded; execute an active command and re-scan (finding %s still %s)", action.CommandID, action.FindingID, findingStatus)
					} else {
						note = fmt.Sprintf("migration %s succeeded but finding %s is still %s; re-scan required", action.CommandID, action.FindingID, findingStatus)
					}
					outcome = "in_progress"
					resp.InProgress++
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

		updated, uerr := a.store.UpdateCrisisActionVerification(r.Context(), tenant, planID, action.ActionID, newStatus, lastError, crisisTruncateRunes(note, 500), actor, now)
		if uerr != nil {
			writeError(w, uerr)
			return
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
		updatedPlan, uerr := a.store.UpdateCrisisPlanStatus(r.Context(), tenant, planID, crisis.PlanStatusResolved, now)
		if uerr != nil {
			writeError(w, uerr)
			return
		}
		plan = updatedPlan
		resp.AutoResolved = true
	} else {
		refreshed, ferr := a.store.GetCrisisPlan(r.Context(), tenant, planID)
		if ferr != nil {
			writeError(w, ferr)
			return
		}
		plan = refreshed
	}
	resp.PlanStatus = plan.Status
	resp.Plan = plan
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_PLAN_VERIFY",
		Details: fmt.Sprintf("plan_id=%s checked=%d verified=%d blocked=%d in_progress=%d reopened=%d open=%d dismissed=%d auto_resolved=%t",
			planID, resp.Checked, resp.Verified, resp.Blocked, resp.InProgress, resp.Reopened, resp.Open, resp.Dismissed, resp.AutoResolved),
	})
	writeJSON(w, http.StatusOK, resp)
}
