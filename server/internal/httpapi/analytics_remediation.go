package httpapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type remediationDailyPoint struct {
	Date           string `json:"date"`
	Created        int    `json:"created"`
	Resolved       int    `json:"resolved"`
	Reopened       int    `json:"reopened"`
	ResolvedOnTime int    `json:"resolved_on_time"`
	ResolvedLate   int    `json:"resolved_late"`
	Open           int    `json:"open"`
	NetChange      int    `json:"net_change"`
}

type remediationTotals struct {
	Created                  int      `json:"created"`
	Resolved                 int      `json:"resolved"`
	Reopened                 int      `json:"reopened"`
	ResolvedOnTime           int      `json:"resolved_on_time"`
	ResolvedLate             int      `json:"resolved_late"`
	Open                     int      `json:"open"`
	Closed                   int      `json:"closed"`
	OpenAtWindowStart        int      `json:"open_at_window_start"`
	NetChange                int      `json:"net_change"`
	VelocityPerDay           float64  `json:"velocity_per_day"`
	MeanTimeToRemediateHours *float64 `json:"mean_time_to_remediate_hours"`
	WindowDays               int      `json:"window_days"`
}

type remediationSLA struct {
	AssignedTotal int      `json:"assigned_total"`
	OpenOverdue   int      `json:"open_overdue"`
	ClosedLate    int      `json:"closed_late"`
	ClosedOnTime  int      `json:"closed_on_time"`
	BreachedTotal int      `json:"breached_total"`
	OnTrackTotal  int      `json:"on_track_total"`
	BreachRatePct *float64 `json:"breach_rate_pct"`
	DueNext7Days  int      `json:"due_next_7_days"`
	DueNext30Days int      `json:"due_next_30_days"`
}

type remediationAnalyticsResponse struct {
	TenantID string                  `json:"tenant_id"`
	Days     int                     `json:"days"`
	Since    time.Time               `json:"since"`
	Until    time.Time               `json:"until"`
	Daily    []remediationDailyPoint `json:"daily"`
	Totals   remediationTotals       `json:"totals"`
	SLA      remediationSLA          `json:"sla"`
}

func closedFindingStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "remediated", "accepted_risk", "false_positive", "resolved", "accepted":
		return true
	default:
		return false
	}
}

// remediationAnalytics handles GET /api/analytics/remediation: tenant-scoped
// remediation burn-down/velocity, mean time to remediate and SLA history
// derived from current findings, lifecycle events and remediation assignments.
func (a *API) remediationAnalytics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	days := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 365 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "days must be an integer between 1 and 365"})
			return
		}
		days = n
	}
	tenant := TenantFromContext(r.Context())
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	start := today.AddDate(0, 0, -(days - 1))

	findings, err := a.store.Findings(r.Context(), 10000, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	events, err := a.store.TenantLifecycleEvents(r.Context(), tenant, start)
	if err != nil {
		writeError(w, err)
		return
	}
	assignments, err := a.store.ListFindingAssignments(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}

	daily := make([]remediationDailyPoint, days)
	indexByDay := make(map[string]int, days)
	for i := 0; i < days; i++ {
		key := start.AddDate(0, 0, i).Format("2006-01-02")
		daily[i] = remediationDailyPoint{Date: key}
		indexByDay[key] = i
	}

	byID := make(map[string]store.Finding, len(findings))
	currentOpen := 0
	for _, f := range findings {
		byID[f.FindingID] = f
		if !closedFindingStatus(f.Status) {
			currentOpen++
		}
		if f.CreatedAt.IsZero() {
			continue
		}
		if idx, ok := indexByDay[f.CreatedAt.UTC().Format("2006-01-02")]; ok {
			daily[idx].Created++
		}
	}

	dueByFinding := make(map[string]*time.Time, len(assignments))
	for _, asn := range assignments {
		dueByFinding[asn.FindingID] = asn.DueDate
	}

	var totalHours float64
	resolvedTimed := 0
	seenResolved := make(map[string]bool)
	for _, e := range events {
		idx, ok := indexByDay[e.OccurredAt.UTC().Format("2006-01-02")]
		if !ok {
			continue
		}
		fromClosed := closedFindingStatus(e.FromStatus)
		toClosed := closedFindingStatus(e.ToStatus)
		if !fromClosed && toClosed {
			daily[idx].Resolved++
			if due, hasDue := dueByFinding[e.FindingID]; hasDue && due != nil {
				dueEnd := time.Date(due.Year(), due.Month(), due.Day(), 0, 0, 0, 0, time.UTC).Add(24 * time.Hour)
				if e.OccurredAt.UTC().After(dueEnd) {
					daily[idx].ResolvedLate++
				} else {
					daily[idx].ResolvedOnTime++
				}
			}
			if f, exists := byID[e.FindingID]; exists && !f.CreatedAt.IsZero() && !seenResolved[e.FindingID] {
				if hours := e.OccurredAt.Sub(f.CreatedAt).Hours(); hours >= 0 {
					totalHours += hours
					resolvedTimed++
				}
				seenResolved[e.FindingID] = true
			}
		} else if e.EventType == "reopened" || (fromClosed && !toClosed) {
			daily[idx].Reopened++
		}
	}

	runningOpen := currentOpen
	var totals remediationTotals
	totals.Open = currentOpen
	totals.WindowDays = days
	for i := days - 1; i >= 0; i-- {
		if runningOpen < 0 {
			runningOpen = 0
		}
		daily[i].Open = runningOpen
		daily[i].NetChange = daily[i].Created + daily[i].Reopened - daily[i].Resolved
		runningOpen -= daily[i].NetChange
	}
	if runningOpen < 0 {
		runningOpen = 0
	}
	totals.OpenAtWindowStart = runningOpen
	for _, point := range daily {
		totals.Created += point.Created
		totals.Resolved += point.Resolved
		totals.Reopened += point.Reopened
		totals.ResolvedOnTime += point.ResolvedOnTime
		totals.ResolvedLate += point.ResolvedLate
	}
	totals.Closed = len(findings) - currentOpen
	if totals.Closed < 0 {
		totals.Closed = 0
	}
	totals.NetChange = currentOpen - totals.OpenAtWindowStart
	totals.VelocityPerDay = float64(totals.Resolved) / float64(days)
	if resolvedTimed > 0 {
		mean := totalHours / float64(resolvedTimed)
		totals.MeanTimeToRemediateHours = &mean
	}

	var sla remediationSLA
	for _, asn := range assignments {
		f, visible := byID[asn.FindingID]
		if !visible {
			continue
		}
		if asn.AssignedTo == "" && asn.DueDate == nil {
			continue
		}
		sla.AssignedTotal++
		if closedFindingStatus(f.Status) || asn.DueDate == nil {
			continue
		}
		dueEnd := time.Date(asn.DueDate.Year(), asn.DueDate.Month(), asn.DueDate.Day(), 0, 0, 0, 0, time.UTC).Add(24 * time.Hour)
		if dueEnd.Before(now) {
			sla.OpenOverdue++
			continue
		}
		if delta := dueEnd.Sub(now); delta <= 7*24*time.Hour {
			sla.DueNext7Days++
		}
		if delta := dueEnd.Sub(now); delta <= 30*24*time.Hour {
			sla.DueNext30Days++
		}
	}
	sla.ClosedOnTime = totals.ResolvedOnTime
	sla.ClosedLate = totals.ResolvedLate
	sla.BreachedTotal = sla.OpenOverdue + sla.ClosedLate
	sla.OnTrackTotal = sla.AssignedTotal - sla.BreachedTotal
	if sla.OnTrackTotal < 0 {
		sla.OnTrackTotal = 0
	}
	if sla.AssignedTotal > 0 {
		rate := float64(sla.BreachedTotal) * 100.0 / float64(sla.AssignedTotal)
		sla.BreachRatePct = &rate
	}

	writeJSON(w, http.StatusOK, remediationAnalyticsResponse{
		TenantID: tenant,
		Days:     days,
		Since:    start,
		Until:    now,
		Daily:    daily,
		Totals:   totals,
		SLA:      sla,
	})
}
