package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type remediationMockStore struct {
	*handlerMockStore
	findings       []store.Finding
	events         []store.FindingLifecycleEvent
	assignments    []store.FindingAssignment
	findingsErr    error
	eventsErr      error
	assignmentsErr error
	gotTenant      string
	gotLimit       int
	gotSince       time.Time
	gotEventTenant string
}

func (m *remediationMockStore) Findings(_ context.Context, limit int, tenantID string) ([]store.Finding, error) {
	m.gotLimit = limit
	m.gotTenant = tenantID
	if m.findingsErr != nil {
		return nil, m.findingsErr
	}
	return m.findings, nil
}

func (m *remediationMockStore) TenantLifecycleEvents(_ context.Context, tenantID string, since time.Time) ([]store.FindingLifecycleEvent, error) {
	m.gotEventTenant = tenantID
	m.gotSince = since
	if m.eventsErr != nil {
		return nil, m.eventsErr
	}
	return m.events, nil
}

func (m *remediationMockStore) ListFindingAssignments(_ context.Context) ([]store.FindingAssignment, error) {
	if m.assignmentsErr != nil {
		return nil, m.assignmentsErr
	}
	return m.assignments, nil
}

func decodeRemediation(t *testing.T, w *httptest.ResponseRecorder) remediationAnalyticsResponse {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var resp remediationAnalyticsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode remediation analytics: %v (%s)", err, w.Body.String())
	}
	return resp
}

func dayPoint(t *testing.T, resp remediationAnalyticsResponse, date string) remediationDailyPoint {
	t.Helper()
	for _, p := range resp.Daily {
		if p.Date == date {
			return p
		}
	}
	t.Fatalf("date %s missing from %+v", date, resp.Daily)
	return remediationDailyPoint{}
}

func TestRemediationAnalyticsBurnDownVelocityAndSLA(t *testing.T) {
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	start := today.AddDate(0, 0, -6)
	day := func(offset int) time.Time { return start.AddDate(0, 0, offset) }
	due := func(offset int) *time.Time {
		d := day(offset)
		return &d
	}
	st := &remediationMockStore{
		handlerMockStore: &handlerMockStore{},
		findings: []store.Finding{
			{FindingID: "old", Status: "open", CreatedAt: day(-4).Add(5 * time.Hour)},
			{FindingID: "f5", Status: "open", CreatedAt: day(-3).Add(5 * time.Hour)},
			{FindingID: "f1", Status: "remediated", CreatedAt: day(0).Add(10 * time.Hour)},
			{FindingID: "f2", Status: "open", CreatedAt: day(1).Add(9 * time.Hour)},
			{FindingID: "f3", Status: "accepted_risk", CreatedAt: day(3).Add(8 * time.Hour)},
		},
		events: []store.FindingLifecycleEvent{
			{EventID: "e1", FindingID: "f1", EventType: "status_change", FromStatus: "open", ToStatus: "remediated", OccurredAt: day(1).Add(12 * time.Hour)},
			{EventID: "e2", FindingID: "f3", EventType: "status_change", FromStatus: "open", ToStatus: "accepted_risk", OccurredAt: day(3).Add(10 * time.Hour)},
			{EventID: "e3", FindingID: "f5", EventType: "reopened", FromStatus: "remediated", ToStatus: "open", OccurredAt: day(5).Add(11 * time.Hour)},
		},
		assignments: []store.FindingAssignment{
			{FindingID: "f1", AssignedTo: "alice", DueDate: due(1)},
			{FindingID: "f3", AssignedTo: "bob", DueDate: due(2)},
			{FindingID: "f2", AssignedTo: "carol", DueDate: due(0)},
			{FindingID: "old", AssignedTo: "dave", DueDate: due(9)},
			{FindingID: "not-visible", AssignedTo: "eve", DueDate: due(1)},
		},
	}
	api := &API{store: st}
	w := httptest.NewRecorder()
	api.remediationAnalytics(w, iamCtxRequest(http.MethodGet, "/api/analytics/remediation?days=7", "", "viewer-a", "viewer", "tenant-a"))
	resp := decodeRemediation(t, w)
	if resp.TenantID != "tenant-a" || resp.Days != 7 || len(resp.Daily) != 7 {
		t.Fatalf("unexpected header: tenant=%s days=%d points=%d", resp.TenantID, resp.Days, len(resp.Daily))
	}
	if st.gotTenant != "tenant-a" || st.gotEventTenant != "tenant-a" || st.gotLimit != 10000 {
		t.Fatalf("store calls: findings=(%s,%d) events=%s", st.gotTenant, st.gotLimit, st.gotEventTenant)
	}
	if got := st.gotSince.Format("2006-01-02"); got != start.Format("2006-01-02") {
		t.Fatalf("events since = %s, want %s", got, start.Format("2006-01-02"))
	}

	wantDaily := map[string]remediationDailyPoint{
		"0": {Date: day(0).Format("2006-01-02"), Created: 1, Reopened: 0, Resolved: 0, Open: 2, NetChange: 1},
		"1": {Date: day(1).Format("2006-01-02"), Created: 1, Resolved: 1, ResolvedOnTime: 1, Open: 2, NetChange: 0},
		"2": {Date: day(2).Format("2006-01-02"), Open: 2},
		"3": {Date: day(3).Format("2006-01-02"), Created: 1, Resolved: 1, ResolvedLate: 1, Open: 2, NetChange: 0},
		"4": {Date: day(4).Format("2006-01-02"), Open: 2},
		"5": {Date: day(5).Format("2006-01-02"), Reopened: 1, Open: 3, NetChange: 1},
		"6": {Date: day(6).Format("2006-01-02"), Open: 3},
	}
	for key, want := range wantDaily {
		got := dayPoint(t, resp, want.Date)
		if got != want {
			t.Fatalf("day %s = %+v, want %+v", key, got, want)
		}
	}

	tot := resp.Totals
	if tot.Created != 3 || tot.Resolved != 2 || tot.Reopened != 1 || tot.ResolvedOnTime != 1 || tot.ResolvedLate != 1 ||
		tot.Open != 3 || tot.Closed != 2 || tot.OpenAtWindowStart != 1 || tot.NetChange != 2 || tot.WindowDays != 7 {
		t.Fatalf("unexpected totals: %+v", tot)
	}
	if diff := tot.VelocityPerDay - 2.0/7.0; diff < -0.0001 || diff > 0.0001 {
		t.Fatalf("velocity = %v, want 2/7", tot.VelocityPerDay)
	}
	if tot.MeanTimeToRemediateHours == nil || *tot.MeanTimeToRemediateHours != 14 {
		t.Fatalf("mean time = %v, want 14h", tot.MeanTimeToRemediateHours)
	}

	sla := resp.SLA
	if sla.AssignedTotal != 4 || sla.OpenOverdue != 1 || sla.ClosedLate != 1 || sla.ClosedOnTime != 1 ||
		sla.BreachedTotal != 2 || sla.OnTrackTotal != 2 || sla.DueNext7Days != 1 || sla.DueNext30Days != 1 {
		t.Fatalf("unexpected SLA: %+v", sla)
	}
	if sla.BreachRatePct == nil || *sla.BreachRatePct != 50 {
		t.Fatalf("SLA breach rate = %v, want 50", sla.BreachRatePct)
	}
}

func TestRemediationAnalyticsValidationAndErrors(t *testing.T) {
	st := &remediationMockStore{handlerMockStore: &handlerMockStore{}}
	api := &API{store: st}

	w := httptest.NewRecorder()
	api.remediationAnalytics(w, iamCtxRequest(http.MethodPost, "/api/analytics/remediation", "", "u", "viewer", "t"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", w.Code)
	}
	for _, bad := range []string{"abc", "0", "366"} {
		w = httptest.NewRecorder()
		api.remediationAnalytics(w, iamCtxRequest(http.MethodGet, "/api/analytics/remediation?days="+bad, "", "u", "viewer", "t"))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "days must be") {
			t.Fatalf("days=%s: %d %s", bad, w.Code, w.Body.String())
		}
	}

	st.eventsErr = errors.New("lifecycle query failed with secret dsn")
	w = httptest.NewRecorder()
	api.remediationAnalytics(w, iamCtxRequest(http.MethodGet, "/api/analytics/remediation?days=30", "", "u", "viewer", "t"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "secret dsn") {
		t.Fatalf("store error leaked: %d %s", w.Code, w.Body.String())
	}
	st.eventsErr = nil
	st.assignmentsErr = errors.New("assignments failed")
	w = httptest.NewRecorder()
	api.remediationAnalytics(w, iamCtxRequest(http.MethodGet, "/api/analytics/remediation?days=30", "", "u", "viewer", "t"))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("assignments error = %d, want 500", w.Code)
	}
}
