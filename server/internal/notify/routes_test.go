package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type memRouteStore struct {
	mu         sync.Mutex
	seq        uint64
	routes     map[string]store.NotificationRoute
	deliveries map[string]*store.NotificationDelivery
	dueAt      map[string]time.Time
}

func newMemRouteStore() *memRouteStore {
	return &memRouteStore{
		routes:     map[string]store.NotificationRoute{},
		deliveries: map[string]*store.NotificationDelivery{},
		dueAt:      map[string]time.Time{},
	}
}

func (m *memRouteStore) ListNotificationRoutes(_ context.Context, tenantID string) ([]store.NotificationRoute, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.NotificationRoute
	for _, r := range m.routes {
		if r.TenantID == tenantID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memRouteStore) GetNotificationRoute(_ context.Context, tenantID, routeID string) (*store.NotificationRoute, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.routes[routeID]
	if !ok || r.TenantID != tenantID {
		return nil, storeErrNotFound()
	}
	cp := r
	return &cp, nil
}

func storeErrNotFound() error { return errNoRows{} }

type errNoRows struct{}

func (errNoRows) Error() string { return "no rows" }

func (m *memRouteStore) InsertNotificationDelivery(_ context.Context, d *store.NotificationDelivery) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d.DeliveryID == "" {
		m.seq++
		d.DeliveryID = "del-" + time.Now().Format("150405.000000000") + "-" + strconv.FormatUint(m.seq, 10)
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now()
	}
	if d.NextAttemptAt != nil {
		m.dueAt[d.DeliveryID] = *d.NextAttemptAt
	}
	cp := *d
	cp.Payload = append([]byte(nil), d.Payload...)
	m.deliveries[d.DeliveryID] = &cp
	return nil
}

func (m *memRouteStore) RecordNotificationDeliveryAttempt(_ context.Context, deliveryID, status, lastError string, nextAttemptAt *time.Time, delivered bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deliveries[deliveryID]
	if !ok {
		return errNoRows{}
	}
	d.Status = status
	d.Attempts++
	d.LastError = lastError
	d.NextAttemptAt = nextAttemptAt
	if nextAttemptAt != nil {
		m.dueAt[deliveryID] = *nextAttemptAt
	} else {
		delete(m.dueAt, deliveryID)
	}
	if delivered {
		now := time.Now()
		d.DeliveredAt = &now
	}
	return nil
}

func (m *memRouteStore) RecentNotificationDelivery(_ context.Context, routeID, findingID string, since time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.deliveries {
		if d.RouteID == routeID && d.FindingID == findingID && !d.CreatedAt.Before(since) && d.Status != "skipped_dedup" {
			return true, nil
		}
	}
	return false, nil
}

func (m *memRouteStore) ListDueNotificationDeliveries(_ context.Context, _ int) ([]store.NotificationDelivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.NotificationDelivery
	for id, d := range m.deliveries {
		if (d.Status == "pending" || d.Status == "retrying") && d.NextAttemptAt != nil {
			if !d.NextAttemptAt.After(time.Now()) {
				out = append(out, *d)
				delete(m.dueAt, id)
			}
		}
	}
	return out, nil
}

func TestDispatchDedupAndSlackDelivery(t *testing.T) {
	var mu sync.Mutex
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "RSA-2048") {
			t.Errorf("slack body missing summary: %s", body)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st := newMemRouteStore()
	st.routes["r1"] = store.NotificationRoute{
		RouteID: "r1", TenantID: "acme", Name: "sec-slack", Channel: "slack",
		Target: srv.URL + "/hook", MinSeverity: 5, DedupMinutes: 60, Enabled: true,
	}
	alert := sampleAlert()
	alert.TenantID = "acme"
	Dispatch(context.Background(), st, "acme", alert, srv.Client(), nil)
	Dispatch(context.Background(), st, "acme", alert, srv.Client(), nil)
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("slack calls = %d, want 1 (dedup window)", gotCalls)
	}
	if len(st.deliveries) != 1 {
		t.Fatalf("deliveries = %d, want 1", len(st.deliveries))
	}
	for _, d := range st.deliveries {
		if d.Status != "success" || d.Attempts != 1 || d.DeliveredAt == nil {
			t.Fatalf("delivery = %+v", d)
		}
	}
}

func TestDispatchTenantIsolation(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got[r.URL.Path]++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	st := newMemRouteStore()
	st.routes["a"] = store.NotificationRoute{RouteID: "a", TenantID: "tenant-a", Name: "a", Channel: "teams", Target: srv.URL + "/a", MinSeverity: 5, DedupMinutes: 60, Enabled: true}
	st.routes["b"] = store.NotificationRoute{RouteID: "b", TenantID: "tenant-b", Name: "b", Channel: "teams", Target: srv.URL + "/b", MinSeverity: 5, DedupMinutes: 60, Enabled: true}
	Dispatch(context.Background(), st, "tenant-a", sampleAlert(), srv.Client(), nil)
	mu.Lock()
	defer mu.Unlock()
	if got["/a"] != 1 || got["/b"] != 0 {
		t.Fatalf("tenant routing leaked: %+v", got)
	}
}

func TestDispatchQuietHoursQueuesPending(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	st := newMemRouteStore()
	now := time.Now().UTC()
	// Make a quiet window around now by using a 24h window except one minute:
	// simplest: set quiet_start/end to cover all but a future minute is awkward;
	// instead test QuietUntil directly and use a route with quiet window that is
	// definitely active (start=one minute before now, end=one minute after, handling wrap).
	start := now.Add(-2 * time.Hour)
	end := now.Add(2 * time.Hour)
	st.routes["q"] = store.NotificationRoute{
		RouteID: "q", TenantID: "default", Name: "quiet", Channel: "teams", Target: srv.URL, MinSeverity: 5, DedupMinutes: 60, Enabled: true,
		QuietStart: start.Format("15:04"), QuietEnd: end.Format("15:04"),
	}
	// If the window wraps midnight, it still covers now.
	Dispatch(context.Background(), st, "default", sampleAlert(), srv.Client(), nil)
	if calls != 0 {
		t.Fatalf("quiet hours should not send immediately, got %d", calls)
	}
	if len(st.deliveries) != 1 {
		t.Fatalf("deliveries = %d, want 1 queued", len(st.deliveries))
	}
	for _, d := range st.deliveries {
		if d.Status != "pending" || d.NextAttemptAt == nil || !d.NextAttemptAt.After(time.Now()) {
			t.Fatalf("queued delivery = %+v", d)
		}
	}
	if _, quiet := QuietUntil(st.routes["q"], now.Add(3*time.Hour)); quiet {
		t.Fatal("expected quiet window to end within 3h")
	}
}

func TestQuietUntilWrapMidnight(t *testing.T) {
	r := store.NotificationRoute{QuietStart: "22:00", QuietEnd: "06:00"}
	at := func(h, m int) time.Time { return time.Date(2026, 1, 2, h, m, 0, 0, time.UTC) }
	next, quiet := QuietUntil(r, at(23, 30))
	if !quiet || !next.Equal(time.Date(2026, 1, 3, 6, 0, 0, 0, time.UTC)) {
		t.Fatalf("23:30 -> %v quiet=%v", next, quiet)
	}
	next, quiet = QuietUntil(r, at(5, 0))
	if !quiet || !next.Equal(time.Date(2026, 1, 2, 6, 0, 0, 0, time.UTC)) {
		t.Fatalf("05:00 -> %v quiet=%v", next, quiet)
	}
	if _, quiet = QuietUntil(r, at(12, 0)); quiet {
		t.Fatal("12:00 should not be quiet")
	}
}

func TestFailedDeliveryRetriesThenSucceeds(t *testing.T) {
	var mu sync.Mutex
	fail := true
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		shouldFail := fail
		mu.Unlock()
		if shouldFail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	st := newMemRouteStore()
	st.routes["r"] = store.NotificationRoute{RouteID: "r", TenantID: "default", Name: "hooks", Channel: "teams", Target: srv.URL, MinSeverity: 5, DedupMinutes: 60, Enabled: true}
	d, err := DispatchToRoute(context.Background(), st, st.routes["r"], sampleAlert(), srv.Client(), nil)
	if err == nil {
		t.Fatal("expected first attempt failure")
	}
	if d.Status != "retrying" || d.Attempts != 1 || d.NextAttemptAt == nil {
		t.Fatalf("delivery after failure = %+v", d)
	}
	// Force the retry to be due now and flip the remote to succeed.
	mu.Lock()
	fail = false
	mu.Unlock()
	past := time.Now().Add(-time.Second)
	st.mu.Lock()
	st.deliveries[d.DeliveryID].NextAttemptAt = &past
	st.mu.Unlock()
	handled := ProcessDueDeliveries(context.Background(), st, srv.Client(), nil)
	if handled != 1 {
		t.Fatalf("handled = %d, want 1", handled)
	}
	got := st.deliveries[d.DeliveryID]
	if got.Status != "success" || got.Attempts != 2 || got.DeliveredAt == nil || got.LastError != "" {
		t.Fatalf("delivery after retry = %+v", got)
	}
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("calls = %d, want 2", gotCalls)
	}
}

func TestWebhookRouteSignsBodyAndEmailSends(t *testing.T) {
	var gotSig, gotToken string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Janus-Signature")
		gotToken = r.Header.Get("X-Janus-Token")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	route := store.NotificationRoute{RouteID: "w", TenantID: "default", Channel: "webhook", Target: srv.URL, Config: map[string]string{"secret": "topsecret"}}
	if err := SendRoute(context.Background(), route, sampleAlert(), srv.Client(), nil); err != nil {
		t.Fatalf("SendRoute webhook: %v", err)
	}
	if gotToken != "topsecret" || gotSig != signBody("topsecret", gotBody) {
		t.Fatalf("signature/token mismatch: token=%q sig=%q", gotToken, gotSig)
	}
	var decoded Alert
	if err := json.Unmarshal(gotBody, &decoded); err != nil || decoded.FindingID != "f-123" {
		t.Fatalf("webhook body = %s err=%v", gotBody, err)
	}

	var mailTo []string
	var mailMsg string
	fakeSMTP := func(_ string, _ smtp.Auth, from string, to []string, msg []byte) error {
		if from != "janus@example.com" {
			t.Errorf("from = %q", from)
		}
		mailTo = to
		mailMsg = string(msg)
		return nil
	}
	emailRoute := store.NotificationRoute{
		RouteID: "e", TenantID: "default", Channel: "email", Target: "soc@example.com, ops@example.com",
		Config: map[string]string{"smtp_addr": "smtp.example.com:25", "smtp_from": "janus@example.com"},
	}
	if err := SendRoute(context.Background(), emailRoute, sampleAlert(), nil, fakeSMTP); err != nil {
		t.Fatalf("SendRoute email: %v", err)
	}
	if len(mailTo) != 2 || !strings.Contains(mailMsg, "Subject: [Janus][sev5]") || !strings.Contains(mailMsg, "f-123") {
		t.Fatalf("email to=%v msg=%s", mailTo, mailMsg)
	}
}

func TestOpsgenieAndTeamsPayloads(t *testing.T) {
	var reqs []*http.Request
	var bodies []map[string]any
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		reqs = append(reqs, r)
		bodies = append(bodies, m)
		return &http.Response{StatusCode: 202, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}
	if err := SendRoute(context.Background(), store.NotificationRoute{Channel: "opsgenie", Target: "genie-key"}, sampleAlert(), client, nil); err != nil {
		t.Fatalf("opsgenie: %v", err)
	}
	if len(reqs) != 1 || reqs[0].URL.Host != "api.opsgenie.com" || reqs[0].Header.Get("Authorization") != "GenieKey genie-key" {
		t.Fatalf("opsgenie request = %+v", reqs[0])
	}
	if bodies[0]["alias"] != "janus-f-123" {
		t.Fatalf("opsgenie alias = %v", bodies[0]["alias"])
	}
	if err := SendRoute(context.Background(), store.NotificationRoute{Channel: "teams", Target: "https://example.test/hook"}, sampleAlert(), client, nil); err != nil {
		t.Fatalf("teams: %v", err)
	}
	if len(reqs) != 2 || bodies[1]["@type"] != "MessageCard" {
		t.Fatalf("teams body = %+v", bodies[1])
	}
}

func TestDispatchDetailedOutcomesQuietHoursDedupAndFilters(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st := newMemRouteStore()
	now := time.Now().UTC()
	quietStart := now.Add(-5 * time.Minute).Format("15:04")
	quietEnd := now.Add(5 * time.Minute).Format("15:04")
	if quietStart == quietEnd {
		quietEnd = now.Add(6 * time.Minute).Format("15:04")
	}
	st.routes["r-slack"] = store.NotificationRoute{
		RouteID: "r-slack", TenantID: "acme", Name: "SOC Slack", Channel: "slack",
		Target: srv.URL, MinSeverity: 5, DedupMinutes: 60, Enabled: true,
	}
	st.routes["r-off"] = store.NotificationRoute{
		RouteID: "r-off", TenantID: "acme", Channel: "webhook", Target: "https://example.invalid", MinSeverity: 1, Enabled: false,
	}
	st.routes["r-min"] = store.NotificationRoute{
		RouteID: "r-min", TenantID: "acme", Channel: "webhook", Target: "https://example.invalid", MinSeverity: 6, Enabled: true,
	}
	st.routes["r-quiet"] = store.NotificationRoute{
		RouteID: "r-quiet", TenantID: "acme", Channel: "webhook", Target: "https://example.invalid", MinSeverity: 1,
		QuietStart: quietStart, QuietEnd: quietEnd, Enabled: true,
	}
	alert := sampleAlert()
	alert.TenantID = "acme"

	byRoute := func(outcomes []DispatchOutcome) map[string]DispatchOutcome {
		t.Helper()
		m := map[string]DispatchOutcome{}
		for _, o := range outcomes {
			m[o.RouteID] = o
		}
		return m
	}
	outcomes := DispatchDetailed(context.Background(), st, "acme", alert, DispatchOptions{}, srv.Client(), nil)
	if len(outcomes) != 4 {
		t.Fatalf("outcomes = %+v, want 4", outcomes)
	}
	got := byRoute(outcomes)
	if o := got["r-slack"]; o.Status != "success" || o.DeliveryID == "" || o.Channel != "slack" || o.RouteName != "SOC Slack" {
		t.Fatalf("slack outcome = %+v", o)
	}
	if o := got["r-off"]; o.Status != "skipped" || o.Reason != "disabled" {
		t.Fatalf("disabled outcome = %+v", o)
	}
	if o := got["r-min"]; o.Status != "skipped" || o.Reason != "severity_below_minimum" {
		t.Fatalf("severity outcome = %+v", o)
	}
	if o := got["r-quiet"]; o.Status != "pending" || o.Reason != "quiet_hours" || o.DeliveryID == "" {
		t.Fatalf("quiet outcome = %+v", o)
	}
	if len(st.deliveries) != 2 {
		t.Fatalf("deliveries after first dispatch = %d, want 2", len(st.deliveries))
	}
	pendingSeen := false
	for _, d := range st.deliveries {
		if d.RouteID == "r-quiet" && d.Status == "pending" && d.NextAttemptAt != nil {
			pendingSeen = true
		}
	}
	if !pendingSeen {
		t.Fatalf("quiet delivery not queued pending: %+v", st.deliveries)
	}

	// Second dispatch dedups the slack route but queues the dedup-free quiet
	// route again.
	outcomes = DispatchDetailed(context.Background(), st, "acme", alert, DispatchOptions{}, srv.Client(), nil)
	got = byRoute(outcomes)
	if o := got["r-slack"]; o.Status != "skipped" || o.Reason != "deduplicated" || o.DeliveryID != "" {
		t.Fatalf("dedup outcome = %+v", o)
	}
	mu.Lock()
	callCount := calls
	mu.Unlock()
	if callCount != 1 {
		t.Fatalf("slack calls = %d, want 1", callCount)
	}

	// Route filter plus ignore_dedup sends only the selected route.
	outcomes = DispatchDetailed(context.Background(), st, "acme", alert,
		DispatchOptions{RouteIDs: []string{"r-slack"}, IgnoreDedup: true}, srv.Client(), nil)
	if len(outcomes) != 1 || outcomes[0].RouteID != "r-slack" || outcomes[0].Status != "success" {
		t.Fatalf("filtered outcomes = %+v", outcomes)
	}
	mu.Lock()
	callCount = calls
	mu.Unlock()
	if callCount != 2 {
		t.Fatalf("slack calls after ignore_dedup = %d, want 2", callCount)
	}

	// Unknown route filter surfaces route_not_found without sending.
	outcomes = DispatchDetailed(context.Background(), st, "acme", alert,
		DispatchOptions{RouteIDs: []string{"missing-route"}}, srv.Client(), nil)
	if len(outcomes) != 1 || outcomes[0].RouteID != "missing-route" ||
		outcomes[0].Status != "skipped" || outcomes[0].Reason != "route_not_found" {
		t.Fatalf("missing route outcomes = %+v", outcomes)
	}

	// Other tenants see none of acme's routes.
	if other := DispatchDetailed(context.Background(), st, "other", alert, DispatchOptions{}, srv.Client(), nil); len(other) != 0 {
		t.Fatalf("cross-tenant outcomes = %+v", other)
	}
}

func TestNextRetryDelayBounds(t *testing.T) {
	for attempt := 1; attempt <= 12; attempt++ {
		d := NextRetryDelay(attempt)
		if d <= 0 {
			t.Fatalf("attempt %d delay %v", attempt, d)
		}
		base := float64(int64(1) << uint(attempt))
		if base > 300 {
			base = 300
		}
		min := time.Duration(base * float64(time.Second))
		max := time.Duration(base * 1.25 * float64(time.Second))
		if d < min-2*time.Millisecond || d > max+2*time.Millisecond {
			t.Fatalf("attempt %d delay %v outside [%v,%v]", attempt, d, min, max)
		}
	}
}
