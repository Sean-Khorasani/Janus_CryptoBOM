package notify

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	// DefaultCaseSLAInterval is how often the background worker claims
	// overdue SOC cases for escalation.
	DefaultCaseSLAInterval = 5 * time.Minute
	// DefaultCaseSLACooldown is the minimum time between two escalations for
	// the same case.
	DefaultCaseSLACooldown = 4 * time.Hour
	caseSLABatchSize       = 100
)

// CaseSLAStore is the subset of store.Store used by case SLA escalation.
type CaseSLAStore interface {
	RouteStore
	ClaimOverdueSOCCases(ctx context.Context, now, olderThan time.Time, limit int) ([]store.SOCCase, error)
	InsertAuditLog(ctx context.Context, al *store.AuditLog) error
}

// SOCCasePrioritySeverity maps a case priority to notification severity.
func SOCCasePrioritySeverity(priority string) int {
	switch priority {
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

// CaseSLAAlert turns an overdue SOC case into a human-facing alert. The
// finding id includes the escalation counter so each claimed escalation is
// distinct while route dedup still suppresses duplicate deliveries for the
// same escalation event.
func CaseSLAAlert(c store.SOCCase, now time.Time) Alert {
	queue := c.Queue
	if queue == "" {
		queue = "triage"
	}
	assignee := c.Assignee
	if assignee == "" {
		assignee = "unassigned"
	}
	dueText := "unknown"
	if c.DueAt != nil {
		dueText = c.DueAt.UTC().Format(time.RFC3339)
	}
	description := fmt.Sprintf("SOC case %s (%s priority, status %s, queue %s, assignee %s) was due at %s",
		c.CaseID, c.Priority, c.Status, queue, assignee, dueText)
	if c.DueAt != nil && now.After(*c.DueAt) {
		description += fmt.Sprintf(" (overdue %s)", now.Sub(*c.DueAt).Truncate(time.Minute))
	}
	return Alert{
		Title:       fmt.Sprintf("SOC case SLA overdue: %s", c.Title),
		Severity:    SOCCasePrioritySeverity(c.Priority),
		HostUUID:    "case:" + c.CaseID,
		Algorithm:   "SOC-CASE",
		FindingID:   fmt.Sprintf("case-sla:%s:%d", c.CaseID, c.EscalationCount),
		Description: description,
		PolicyRule:  "CASE-SLA",
	}
}

// DispatchCaseSLAEscalations claims overdue cases due for escalation and
// dispatches alerts through each owning tenant's enabled notification routes,
// recording a CASE_SLA_ESCALATE audit entry per claimed case.
func DispatchCaseSLAEscalations(ctx context.Context, st CaseSLAStore, now time.Time, cooldown time.Duration, limit int, client *http.Client, smtpSend SMTPSendFunc) (int, int) {
	if cooldown <= 0 {
		cooldown = DefaultCaseSLACooldown
	}
	if limit <= 0 {
		limit = caseSLABatchSize
	}
	cases, err := st.ClaimOverdueSOCCases(ctx, now, now.Add(-cooldown), limit)
	if err != nil {
		slog.Warn("SOC case SLA escalation claim failed", "error", err)
		return 0, 0
	}
	claimed, dispatched := 0, 0
	for _, c := range cases {
		claimed++
		alert := CaseSLAAlert(c, now)
		Dispatch(ctx, st, c.TenantID, alert, client, smtpSend)
		dispatched++
		if err := st.InsertAuditLog(ctx, &store.AuditLog{
			Username: "system",
			Action:   "CASE_SLA_ESCALATE",
			TenantID: c.TenantID,
			Details: fmt.Sprintf("case_id=%s priority=%s status=%s queue=%s escalation_count=%d",
				c.CaseID, c.Priority, c.Status, c.Queue, c.EscalationCount),
		}); err != nil {
			slog.Warn("SOC case escalation audit failed", "case_id", c.CaseID, "error", err)
		}
	}
	return claimed, dispatched
}

// RunCaseSLAWorker claims and escalates overdue SOC cases on an interval
// until ctx is cancelled.
func RunCaseSLAWorker(ctx context.Context, st CaseSLAStore, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultCaseSLAInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			scanCtx, cancel := context.WithTimeout(ctx, time.Minute)
			claimed, dispatched := DispatchCaseSLAEscalations(scanCtx, st, time.Now(), DefaultCaseSLACooldown, caseSLABatchSize, nil, nil)
			cancel()
			if claimed > 0 {
				slog.Info("SOC case SLA escalation scan completed", "claimed", claimed, "dispatched", dispatched)
			}
		}
	}
}
