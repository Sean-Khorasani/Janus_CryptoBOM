package httpapi

import (
	"context"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/crisis"
)

var defaultCrisisSLAHours = map[string]int{
	"critical": 4,
	"high":     24,
	"medium":   72,
	"low":      168,
}

// crisisSLACasePriority maps crisis action priority levels P0-P3 onto the
// tenant case SLA priority buckets. P0 is critical, P1 high, P2 medium and
// P3 low.
func crisisSLACasePriority(priorityLevel string) string {
	switch strings.ToUpper(strings.TrimSpace(priorityLevel)) {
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

// crisisSLAHours resolves action SLA hours from the tenant's case SLA policy
// overrides with built-in defaults (critical 4h, high 24h, medium 72h, low
// 168h) for priorities without a configured override.
func (a *API) crisisSLAHours(ctx context.Context, tenant string) map[string]int {
	hours := make(map[string]int, len(defaultCrisisSLAHours))
	for priority, value := range defaultCrisisSLAHours {
		hours[priority] = value
	}
	if a.store == nil {
		return hours
	}
	policies, err := a.store.ListCaseSLAPolicies(ctx, tenant)
	if err != nil {
		return hours
	}
	for _, policy := range policies {
		priority := strings.ToLower(strings.TrimSpace(policy.Priority))
		if priority != "" && policy.ResolutionHours > 0 {
			hours[priority] = policy.ResolutionHours
		}
	}
	return hours
}

func applyCrisisActionSLA(action *crisis.Action, planCreatedAt time.Time, hours map[string]int, now time.Time) {
	if action == nil {
		return
	}
	if planCreatedAt.IsZero() {
		planCreatedAt = now
	}
	h := hours[crisisSLACasePriority(action.PriorityLevel)]
	if h <= 0 {
		h = 24
	}
	due := planCreatedAt.UTC().Add(time.Duration(h) * time.Hour)
	action.SLAHours = h
	action.SLADueAt = &due
	active := action.Status != crisis.ActionStatusDone && action.Status != crisis.ActionStatusDismissed
	action.SLABreached = active && now.UTC().After(due)
}

func applyCrisisPlanSLA(plan *crisis.Plan, hours map[string]int, now time.Time) {
	if plan == nil {
		return
	}
	breached := 0
	for i := range plan.Actions {
		applyCrisisActionSLA(&plan.Actions[i], plan.CreatedAt, hours, now)
		if plan.Actions[i].SLABreached {
			breached++
		}
	}
	plan.Progress.SLABreached = breached
}

// enrichCrisisPlanSLA attaches computed SLA timers/breach state to plan
// actions (and the progress breach count). It does not persist state.
func (a *API) enrichCrisisPlanSLA(ctx context.Context, tenant string, plan *crisis.Plan, now time.Time) {
	if plan == nil {
		return
	}
	applyCrisisPlanSLA(plan, a.crisisSLAHours(ctx, tenant), now)
}
