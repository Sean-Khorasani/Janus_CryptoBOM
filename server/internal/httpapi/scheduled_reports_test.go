package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/webhooksign"
)

type reportScheduleMockStore struct {
	store.Store
	mu        sync.Mutex
	schedules map[string]*store.ReportSchedule
	audits    []store.AuditLog
	overview  *store.Overview
	seq       int
}

func newReportScheduleMockStore() *reportScheduleMockStore {
	return &reportScheduleMockStore{schedules: map[string]*store.ReportSchedule{}}
}

func (m *reportScheduleMockStore) key(tenant, id string) string { return tenant + ":" + id }

func (m *reportScheduleMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func (m *reportScheduleMockStore) Overview(_ context.Context, _ string) (*store.Overview, error) {
	if m.overview != nil {
		return m.overview, nil
	}
	return &store.Overview{Assets: 3, Findings: 5, ReadinessScore: 70}, nil
}

func (m *reportScheduleMockStore) ListReportSchedules(_ context.Context, tenantID string) ([]store.ReportSchedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.ReportSchedule
	for _, s := range m.schedules {
		if s.TenantID == tenantID {
			out = append(out, *s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ScheduleID < out[j].ScheduleID })
	return out, nil
}

func (m *reportScheduleMockStore) GetReportSchedule(_ context.Context, tenantID, scheduleID string) (*store.ReportSchedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.schedules[m.key(tenantID, scheduleID)]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	cp := *s
	return &cp, nil
}

func (m *reportScheduleMockStore) CreateReportSchedule(_ context.Context, s *store.ReportSchedule) (*store.ReportSchedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	cp := *s
	if cp.ScheduleID == "" {
		cp.ScheduleID = "sched-" + string(rune('0'+m.seq))
	}
	cp.CreatedAt = time.Now().UTC()
	cp.UpdatedAt = cp.CreatedAt
	cp.HasSecret = cp.SecretToken != ""
	m.schedules[m.key(cp.TenantID, cp.ScheduleID)] = &cp
	out := cp
	return &out, nil
}

func (m *reportScheduleMockStore) UpdateReportSchedule(_ context.Context, s *store.ReportSchedule) (*store.ReportSchedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.schedules[m.key(s.TenantID, s.ScheduleID)]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	if s.SecretToken != "" {
		existing.SecretToken = s.SecretToken
	}
	existing.Name = s.Name
	existing.Format = s.Format
	existing.IntervalHours = s.IntervalHours
	existing.DeliveryChannel = s.DeliveryChannel
	existing.WebhookURL = s.WebhookURL
	existing.RouteID = s.RouteID
	existing.EmailTo = s.EmailTo
	existing.Enabled = s.Enabled
	existing.HasSecret = existing.SecretToken != ""
	existing.UpdatedAt = time.Now().UTC()
	out := *existing
	return &out, nil
}

func (m *reportScheduleMockStore) DeleteReportSchedule(_ context.Context, tenantID, scheduleID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(tenantID, scheduleID)
	if _, ok := m.schedules[k]; !ok {
		return false, nil
	}
	delete(m.schedules, k)
	return true, nil
}

func (m *reportScheduleMockStore) ClaimDueReportSchedules(_ context.Context, limit int) ([]store.ReportSchedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	var due []*store.ReportSchedule
	for _, s := range m.schedules {
		if s.Enabled && !s.NextRunAt.After(now) {
			due = append(due, s)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].ScheduleID < due[j].ScheduleID })
	if len(due) > limit {
		due = due[:limit]
	}
	var out []store.ReportSchedule
	for _, s := range due {
		s.NextRunAt = now.Add(time.Duration(s.IntervalHours) * time.Hour)
		out = append(out, *s)
	}
	return out, nil
}

func (m *reportScheduleMockStore) RecordReportScheduleResult(_ context.Context, tenantID, scheduleID, status, lastError string, ranAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.schedules[m.key(tenantID, scheduleID)]; ok {
		s.LastRunAt = &ranAt
		s.LastStatus = status
		s.LastError = lastError
		return nil
	}
	return nil
}

func reportReq(method, path, body, user, role, tenant string) *http.Request {
	return iamCtxRequest(method, path, body, user, role, tenant)
}

func TestReportScheduleCRUDValidationAndAudit(t *testing.T) {
	mock := newReportScheduleMockStore()
	api := &API{store: mock}

	call := func(handler func(http.ResponseWriter, *http.Request), method, path, body, user, role, tenant string) *httptest.ResponseRecorder {
		req := reportReq(method, path, body, user, role, tenant)
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"bad json", `{`},
		{"missing name", `{"webhook_url":"https://siem.example.com/hook"}`},
		{"bad format", `{"name":"x","format":"docx","webhook_url":"https://siem.example.com/hook"}`},
		{"bad interval", `{"name":"x","interval_hours":2000,"webhook_url":"https://siem.example.com/hook"}`},
		{"bad url", `{"name":"x","webhook_url":"http://siem.example.com/hook"}`},
		{"control name", `{"name":"bad\nname","webhook_url":"https://siem.example.com/hook"}`},
	} {
		rec := call(api.reportSchedules, http.MethodPost, "/api/reports/schedules", tc.body, "op", "operator", "acme")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}
	rec := call(api.reportSchedules, http.MethodPost, "/api/reports/schedules",
		`{"name":"x","webhook_url":"https://siem.example.com/hook"}`, "viewer", "viewer", "acme")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer create: got %d", rec.Code)
	}

	rec = call(api.reportSchedules, http.MethodPost, "/api/reports/schedules",
		`{"name":"weekly","format":"csv","interval_hours":12,"webhook_url":"https://siem.example.com/hook","secret_token":"s3cr3t-report"}`,
		"op1", "operator", "acme")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "s3cr3t-report") || !strings.Contains(rec.Body.String(), `"has_secret":true`) {
		t.Fatalf("create response leaked or omitted secret mask: %s", rec.Body.String())
	}
	var created store.ReportSchedule
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ScheduleID == "" || created.IntervalHours != 12 || created.Format != "csv" || !created.Enabled {
		t.Fatalf("created schedule = %+v", created)
	}

	rec = call(api.reportSchedules, http.MethodGet, "/api/reports/schedules", "", "v", "viewer", "acme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"weekly"`) || strings.Contains(rec.Body.String(), "s3cr3t-report") {
		t.Fatalf("list acme: %d %s", rec.Code, rec.Body.String())
	}
	rec = call(api.reportSchedules, http.MethodGet, "/api/reports/schedules", "", "v", "viewer", "beta")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("list beta isolation: %d %s", rec.Code, rec.Body.String())
	}

	itemPath := "/api/reports/schedules/" + created.ScheduleID
	rec = call(api.reportScheduleItem, http.MethodGet, itemPath, "", "v", "viewer", "beta")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get: %d", rec.Code)
	}
	rec = call(api.reportScheduleItem, http.MethodPut, itemPath,
		`{"name":"renamed","interval_hours":24,"webhook_url":"https://siem.example.com/v2","secret_token":""}`,
		"op1", "operator", "acme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"renamed"`) || !strings.Contains(rec.Body.String(), `"has_secret":true`) || strings.Contains(rec.Body.String(), "s3cr3t-report") {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	mock.mu.Lock()
	stored := mock.schedules[mock.key("acme", created.ScheduleID)]
	if stored == nil || stored.SecretToken != "s3cr3t-report" || stored.Format != "csv" {
		t.Fatalf("blank secret must preserve stored secret/format: %+v", stored)
	}
	mock.mu.Unlock()
	rec = call(api.reportScheduleItem, http.MethodPut, itemPath,
		`{"name":"hack","webhook_url":"https://siem.example.com/v2"}`, "op", "operator", "beta")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant update: %d", rec.Code)
	}
	rec = call(api.reportScheduleItem, http.MethodDelete, itemPath, "", "op", "operator", "beta")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete: %d", rec.Code)
	}
	rec = call(api.reportScheduleItem, http.MethodDelete, itemPath, "", "op", "operator", "acme")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	rec = call(api.reportScheduleItem, http.MethodGet, itemPath, "", "op", "operator", "acme")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get after delete: %d", rec.Code)
	}

	actions := map[string]bool{}
	for _, a := range mock.audits {
		actions[a.Action] = true
		if strings.Contains(a.Details, "s3cr3t-report") {
			t.Errorf("audit leaked secret: %s", a.Details)
		}
	}
	for _, want := range []string{"REPORT_SCHEDULE_CREATE", "REPORT_SCHEDULE_UPDATE", "REPORT_SCHEDULE_DELETE"} {
		if !actions[want] {
			t.Errorf("missing audit action %s", want)
		}
	}
}

func TestReportScheduleRunAndWorkerDelivery(t *testing.T) {
	var mu sync.Mutex
	status := http.StatusOK
	hits := 0
	var gotPath, gotMethod, gotEvent, gotSchedule, gotFormat, gotToken, gotSig, gotCT string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits++
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotEvent = r.Header.Get("X-Janus-Event")
		gotSchedule = r.Header.Get("X-Janus-Report-Schedule")
		gotFormat = r.Header.Get("X-Janus-Report-Format")
		gotToken = r.Header.Get("X-Janus-Token")
		gotSig = r.Header.Get("X-Janus-Signature")
		gotCT = r.Header.Get("Content-Type")
		gotBody = body
		code := status
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer srv.Close()

	mock := newReportScheduleMockStore()
	sched := &store.ReportSchedule{
		ScheduleID: "sched-run", TenantID: "acme", Name: "Daily", Format: "json",
		IntervalHours: 24, WebhookURL: srv.URL + "/reports", SecretToken: "report-secret",
		Enabled: true, NextRunAt: time.Now().Add(-time.Minute), CreatedBy: "op",
	}
	mock.schedules[mock.key("acme", sched.ScheduleID)] = sched
	api := &API{store: mock}

	req := reportReq(http.MethodPost, "/api/reports/schedules/sched-run/run", "", "op1", "operator", "acme")
	rec := httptest.NewRecorder()
	api.reportScheduleItem(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"delivered"`) {
		t.Fatalf("run now success: %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if gotMethod != http.MethodPost || gotPath != "/reports" || gotEvent != "janus.report" ||
		gotSchedule != "sched-run" || gotFormat != "json" || gotToken != "report-secret" ||
		gotCT != "application/json" ||
		gotSig != webhooksign.Sign("report-secret", gotBody) {
		t.Fatalf("delivery request mismatch: method=%q path=%q event=%q sched=%q format=%q token=%q ct=%q sig=%q",
			gotMethod, gotPath, gotEvent, gotSchedule, gotFormat, gotToken, gotCT, gotSig)
	}
	var payload struct {
		ReportType string         `json:"report_type"`
		TenantID   string         `json:"tenant_id"`
		ScheduleID string         `json:"schedule_id"`
		Overview   store.Overview `json:"overview"`
	}
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatalf("delivery body JSON: %v body=%s", err, string(gotBody))
	}
	if payload.ReportType != "janus_posture_summary" || payload.TenantID != "acme" ||
		payload.ScheduleID != "sched-run" || payload.Overview.Assets != 3 {
		t.Fatalf("delivery payload = %+v", payload)
	}
	mu.Unlock()
	if sched.LastStatus != "delivered" || sched.LastError != "" {
		t.Fatalf("recorded success = %+v", sched)
	}

	// Failure path records failed status and returns 502 with sanitized error.
	mu.Lock()
	status = http.StatusInternalServerError
	mu.Unlock()
	rec = httptest.NewRecorder()
	api.reportScheduleItem(rec, reportReq(http.MethodPost, "/api/reports/schedules/sched-run/run", "", "op1", "operator", "acme"))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"status":"failed"`) ||
		!strings.Contains(rec.Body.String(), "500") {
		t.Fatalf("run now failure: %d %s", rec.Code, rec.Body.String())
	}
	if sched.LastStatus != "failed" || !strings.Contains(sched.LastError, "500") {
		t.Fatalf("recorded failure = %+v", sched)
	}

	// Cross-tenant run is 404.
	rec = httptest.NewRecorder()
	api.reportScheduleItem(rec, reportReq(http.MethodPost, "/api/reports/schedules/sched-run/run", "", "op", "operator", "beta"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant run: %d", rec.Code)
	}

	// Worker claims due schedules, delivers, advances next_run and records status.
	mu.Lock()
	status = http.StatusOK
	hits = 0
	mu.Unlock()
	sched.NextRunAt = time.Now().Add(-time.Minute)
	sched.LastStatus = ""
	before := sched.NextRunAt
	processed, err := api.ProcessDueReportSchedules(context.Background())
	if err != nil || processed != 1 {
		t.Fatalf("process due: processed=%d err=%v", processed, err)
	}
	if sched.LastStatus != "delivered" || !sched.NextRunAt.After(before) {
		t.Fatalf("worker result: %+v", sched)
	}
	mu.Lock()
	if hits != 1 {
		t.Fatalf("worker delivery hits = %d, want 1", hits)
	}
	mu.Unlock()
}
