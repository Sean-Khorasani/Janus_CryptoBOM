package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type caseSLAStore struct {
	*memRouteStore
	cases    []store.SOCCase
	calls    int
	gotNow   time.Time
	gotOlder time.Time
	gotLimit int
	audits   []store.AuditLog
}

func (m *caseSLAStore) ClaimOverdueSOCCases(_ context.Context, now, olderThan time.Time, limit int) ([]store.SOCCase, error) {
	m.calls++
	m.gotNow = now
	m.gotOlder = olderThan
	m.gotLimit = limit
	out := m.cases
	m.cases = nil
	return out, nil
}

func (m *caseSLAStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestCaseSLAAlertSeverityAndContent(t *testing.T) {
	now := time.Date(2027, 4, 1, 12, 0, 0, 0, time.UTC)
	due := now.Add(-90 * time.Minute)
	c := store.SOCCase{
		CaseID: "case-1", TenantID: "tenant-a", Title: "Rotate RSA key",
		Priority: "critical", Status: "in_progress", Queue: "incident",
		Assignee: "alice", DueAt: &due, EscalationCount: 2,
	}
	alert := CaseSLAAlert(c, now)
	if alert.Severity != 5 || alert.Algorithm != "SOC-CASE" || alert.PolicyRule != "CASE-SLA" {
		t.Fatalf("alert = %+v", alert)
	}
	if alert.Title != "SOC case SLA overdue: Rotate RSA key" || alert.FindingID != "case-sla:case-1:2" || alert.HostUUID != "case:case-1" {
		t.Fatalf("alert identity = %+v", alert)
	}
	for _, want := range []string{"case-1", "critical priority", "status in_progress", "queue incident", "assignee alice", "overdue 1h30m0s"} {
		if !strings.Contains(alert.Description, want) {
			t.Fatalf("description missing %q: %s", want, alert.Description)
		}
	}
	if got := SOCCasePrioritySeverity("high"); got != 4 {
		t.Fatalf("high severity = %d", got)
	}
	if got := SOCCasePrioritySeverity("medium"); got != 3 {
		t.Fatalf("medium severity = %d", got)
	}
	if got := SOCCasePrioritySeverity("low"); got != 2 {
		t.Fatalf("low severity = %d", got)
	}
	fallback := CaseSLAAlert(store.SOCCase{CaseID: "case-2", Title: "No due", Priority: "unknown", Status: "new"}, now)
	if fallback.Severity != 3 || !strings.Contains(fallback.Description, "unassigned") || !strings.Contains(fallback.Description, "queue triage") || !strings.Contains(fallback.Description, "due at unknown") {
		t.Fatalf("fallback alert = %+v", fallback)
	}
}

func TestDispatchCaseSLAEscalationsByTenantWithAudit(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st := &caseSLAStore{memRouteStore: newMemRouteStore()}
	st.routes["route-a"] = store.NotificationRoute{
		RouteID: "route-a", TenantID: "tenant-a", Name: "slack-a", Channel: "slack",
		Target: srv.URL, MinSeverity: 1, DedupMinutes: 60, Enabled: true,
	}
	st.routes["route-b"] = store.NotificationRoute{
		RouteID: "route-b", TenantID: "tenant-b", Name: "slack-b", Channel: "slack",
		Target: srv.URL, MinSeverity: 5, DedupMinutes: 60, Enabled: true,
	}
	now := time.Date(2027, 4, 1, 12, 0, 0, 0, time.UTC)
	due := now.Add(-2 * time.Hour)
	st.cases = []store.SOCCase{
		{CaseID: "c1", TenantID: "tenant-a", Title: "RSA cleanup", Priority: "critical", Status: "in_progress", Queue: "incident", Assignee: "alice", DueAt: &due, EscalationCount: 1},
		{CaseID: "c2", TenantID: "tenant-a", Title: "Low risk", Priority: "low", Status: "new", Queue: "triage", DueAt: &due, EscalationCount: 1},
		{CaseID: "c3", TenantID: "tenant-b", Title: "High sev", Priority: "high", Status: "new", Queue: "triage", DueAt: &due, EscalationCount: 2},
	}
	cooldown := 4 * time.Hour
	claimed, dispatched := DispatchCaseSLAEscalations(context.Background(), st, now, cooldown, 10, srv.Client(), nil)
	if claimed != 3 || dispatched != 3 {
		t.Fatalf("claimed=%d dispatched=%d, want 3/3", claimed, dispatched)
	}
	if !st.gotNow.Equal(now) || !st.gotOlder.Equal(now.Add(-cooldown)) || st.gotLimit != 10 {
		t.Fatalf("claim args now=%v older=%v limit=%d", st.gotNow, st.gotOlder, st.gotLimit)
	}
	mu.Lock()
	gotBodies := append([]string(nil), bodies...)
	mu.Unlock()
	if len(gotBodies) != 2 {
		t.Fatalf("delivered %d alerts, want 2 (tenant-b min severity 5 skips high): %v", len(gotBodies), gotBodies)
	}
	joined := strings.Join(gotBodies, "\n")
	if !strings.Contains(joined, "RSA cleanup") || !strings.Contains(joined, "Low risk") || strings.Contains(joined, "High sev") {
		t.Fatalf("unexpected alert bodies: %s", joined)
	}
	if len(st.audits) != 3 {
		t.Fatalf("audits = %+v", st.audits)
	}
	for _, al := range st.audits {
		if al.Action != "CASE_SLA_ESCALATE" || al.Username != "system" || al.TenantID == "" {
			t.Fatalf("audit = %+v", al)
		}
	}
	if !strings.Contains(st.audits[0].Details, "case_id=c1") || !strings.Contains(st.audits[0].Details, "escalation_count=1") {
		t.Fatalf("audit details = %+v", st.audits[0])
	}
}

func TestRunCaseSLAWorkerPollsAndStops(t *testing.T) {
	st := &caseSLAStore{memRouteStore: newMemRouteStore()}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Millisecond)
	defer cancel()
	RunCaseSLAWorker(ctx, st, 10*time.Millisecond)
	if st.calls == 0 {
		t.Fatal("worker did not poll overdue cases")
	}
	if st.gotLimit != caseSLABatchSize {
		t.Fatalf("limit = %d, want %d", st.gotLimit, caseSLABatchSize)
	}
}
