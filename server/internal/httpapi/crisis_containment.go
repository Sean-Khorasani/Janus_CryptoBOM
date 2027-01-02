package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

type crisisContainmentError struct {
	status  int
	message string
}

func (e *crisisContainmentError) Error() string { return e.message }

// activateCrisisContainment snapshots the tenant's active policy profile,
// installs and activates a deterministic containment profile denying the
// scenario's affected algorithms, records the plan state, audits the switch
// and broadcasts it. It is shared by the manual handler and automatic
// triggers.
func (a *API) activateCrisisContainment(ctx context.Context, tenant string, plan *crisis.Plan, actor string, now time.Time) (*crisis.Plan, error) {
	tenant = normalizeTenant(tenant)
	if plan == nil {
		return nil, &crisisContainmentError{status: http.StatusNotFound, message: "crisis plan not found"}
	}
	if plan.Status == crisis.PlanStatusResolved {
		return nil, &crisisContainmentError{status: http.StatusConflict, message: "crisis plan is resolved; reopen it before activating containment"}
	}
	if plan.ContainmentPolicyVersion != "" {
		return nil, &crisisContainmentError{status: http.StatusConflict, message: "containment policy already active for this plan: " + plan.ContainmentPolicyVersion}
	}
	base := a.activeProfileForTenantID(ctx, tenant)
	if base.Version == "" {
		base = policy.NIST2026Profile()
	}
	previousVersion := a.policyProfileActiveVersion(ctx, tenant)
	if previousVersion == "" {
		previousVersion = base.Version
	}
	if _, exists := a.tenantPolicyProfile(ctx, tenant, previousVersion); !exists {
		previousVersion = base.Version
	}
	containment := base
	containment.Version = crisisContainmentPolicyVersion(plan.PlanID)
	containment.DeniedAlgorithms = mergeDeniedAlgorithms(plan.Scenario.AffectedAlgorithms, base.DeniedAlgorithms)
	profileJSON, err := json.Marshal(containment)
	if err != nil {
		return nil, err
	}
	if err := a.store.SaveTenantPolicyProfileRevision(ctx, tenant, containment.Version, string(profileJSON), actor, "crisis_containment"); err != nil {
		return nil, err
	}
	if err := a.store.SetTenantPolicyState(ctx, tenant, containment.Version, actor); err != nil {
		return nil, err
	}
	updated, err := a.store.SetCrisisPlanContainment(ctx, tenant, plan.PlanID, containment.Version, previousVersion, actor, now)
	if err != nil {
		return nil, err
	}
	insertAuditFor(ctx, a.store, &store.AuditLog{
		TenantID: tenant,
		Username: actor,
		Action:   "CRISIS_CONTAINMENT_ACTIVATE",
		Details: fmt.Sprintf("plan_id=%s policy_version=%s previous_version=%s denied_algorithms=%s",
			plan.PlanID, containment.Version, previousVersion, strings.Join(containment.DeniedAlgorithms, ",")),
	})
	if a.wsHub != nil {
		a.wsHub.BroadcastTenant(tenant, "policy_switched", map[string]string{
			"active":   containment.Version,
			"action":   "crisis_containment",
			"plan_id":  plan.PlanID,
			"previous": previousVersion,
		})
	}
	return updated, nil
}

// crisisContainmentPolicyVersion builds a deterministic, policy-version-safe
// version identifier for a crisis plan's emergency containment profile.
func crisisContainmentPolicyVersion(planID string) string {
	lower := strings.ToLower(strings.TrimSpace(planID))
	var b strings.Builder
	for _, r := range lower {
		if b.Len() >= 48 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	cleaned := strings.Trim(b.String(), "-.")
	if cleaned == "" {
		cleaned = "plan"
	}
	return "crisis-" + cleaned
}

func mergeDeniedAlgorithms(groups ...[]string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, group := range groups {
		for _, raw := range group {
			pattern := strings.TrimSpace(raw)
			if pattern == "" {
				continue
			}
			key := strings.ToUpper(pattern)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, pattern)
		}
	}
	return out
}

// crisisPlanContainment handles /api/crisis/plans/{plan_id}/containment/{activate|revert}.
func (a *API) crisisPlanContainment(w http.ResponseWriter, r *http.Request, tenant, planID, action string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	plan, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID)
	if !ok {
		return
	}
	actor := auditActor(r)
	now := time.Now().UTC()
	switch action {
	case "activate":
		updated, err := a.activateCrisisContainment(r.Context(), tenant, plan, actor, now)
		if err != nil {
			var ce *crisisContainmentError
			if errors.As(err, &ce) {
				writeJSON(w, ce.status, map[string]string{"error": ce.message})
				return
			}
			writeError(w, err)
			return
		}
		a.enrichCrisisPlanSLA(r.Context(), tenant, updated, now)
		writeJSON(w, http.StatusOK, updated)
	case "revert":
		if plan.ContainmentPolicyVersion == "" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "no active containment policy for this plan"})
			return
		}
		restoreVersion := plan.PreviousPolicyVersion
		if restoreVersion == "" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "previous policy version was not recorded; activate a policy manually"})
			return
		}
		if current := a.policyProfileActiveVersion(r.Context(), tenant); current != plan.ContainmentPolicyVersion {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": fmt.Sprintf("active policy changed to %s since containment activation (%s); refusing to overwrite", current, plan.ContainmentPolicyVersion),
			})
			return
		}
		if _, exists := a.tenantPolicyProfile(r.Context(), tenant, restoreVersion); !exists {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": fmt.Sprintf("previous policy profile %s is no longer available; activate a policy manually", restoreVersion),
			})
			return
		}
		if err := a.store.SetTenantPolicyState(r.Context(), tenant, restoreVersion, actor); err != nil {
			writeError(w, err)
			return
		}
		updated, err := a.store.SetCrisisPlanContainment(r.Context(), tenant, planID, "", "", "", now)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "CRISIS_CONTAINMENT_REVERT",
			Details: fmt.Sprintf("plan_id=%s restored_version=%s containment_version=%s",
				planID, restoreVersion, plan.ContainmentPolicyVersion),
		})
		if a.wsHub != nil {
			a.wsHub.BroadcastTenant(tenant, "policy_switched", map[string]string{
				"active":  restoreVersion,
				"action":  "crisis_containment_reverted",
				"plan_id": planID,
			})
		}
		a.enrichCrisisPlanSLA(r.Context(), tenant, updated, now)
		writeJSON(w, http.StatusOK, updated)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis containment action not found"})
	}
}
