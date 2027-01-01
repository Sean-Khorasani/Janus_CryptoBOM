package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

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
		if plan.Status == crisis.PlanStatusResolved {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "crisis plan is resolved; reopen it before activating containment"})
			return
		}
		if plan.ContainmentPolicyVersion != "" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "containment policy already active for this plan: " + plan.ContainmentPolicyVersion})
			return
		}
		base := a.activeProfileForTenant(r.Context())
		if base.Version == "" {
			base = policy.NIST2026Profile()
		}
		previousVersion := a.policyProfileActiveVersion(r.Context(), tenant)
		if previousVersion == "" {
			previousVersion = base.Version
		}
		if _, exists := a.tenantPolicyProfile(r.Context(), tenant, previousVersion); !exists {
			previousVersion = base.Version
		}
		containment := base
		containment.Version = crisisContainmentPolicyVersion(planID)
		containment.DeniedAlgorithms = mergeDeniedAlgorithms(plan.Scenario.AffectedAlgorithms, base.DeniedAlgorithms)
		profileJSON, err := json.Marshal(containment)
		if err != nil {
			writeError(w, err)
			return
		}
		if err := a.store.SaveTenantPolicyProfileRevision(r.Context(), tenant, containment.Version, string(profileJSON), actor, "crisis_containment"); err != nil {
			writeError(w, err)
			return
		}
		if err := a.store.SetTenantPolicyState(r.Context(), tenant, containment.Version, actor); err != nil {
			writeError(w, err)
			return
		}
		updated, err := a.store.SetCrisisPlanContainment(r.Context(), tenant, planID, containment.Version, previousVersion, actor, now)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "CRISIS_CONTAINMENT_ACTIVATE",
			Details: fmt.Sprintf("plan_id=%s policy_version=%s previous_version=%s denied_algorithms=%s",
				planID, containment.Version, previousVersion, strings.Join(containment.DeniedAlgorithms, ",")),
		})
		if a.wsHub != nil {
			a.wsHub.BroadcastTenant(tenant, "policy_switched", map[string]string{
				"active":   containment.Version,
				"action":   "crisis_containment",
				"plan_id":  planID,
				"previous": previousVersion,
			})
		}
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
		writeJSON(w, http.StatusOK, updated)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis containment action not found"})
	}
}
