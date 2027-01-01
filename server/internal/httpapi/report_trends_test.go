package httpapi

import (
	"context"
	"encoding/csv"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type reportFormatMockStore struct {
	*handlerMockStore
	snapshots      []store.PostureSnapshot
	snapErr        error
	lastSnapTenant string
	lastSnapLimit  int
	lastSnapSince  time.Time
	overview       *store.Overview
	assets         []store.Asset
	exceptions     []store.ComplianceException
	createdJobs    []string
	job            *store.ExportJob
}

func (m *reportFormatMockStore) ListPostureSnapshots(_ context.Context, tenantID string, since time.Time, limit int) ([]store.PostureSnapshot, error) {
	m.lastSnapTenant = tenantID
	m.lastSnapSince = since
	m.lastSnapLimit = limit
	if m.snapErr != nil {
		return nil, m.snapErr
	}
	return m.snapshots, nil
}

func (m *reportFormatMockStore) Overview(_ context.Context, tenant string) (*store.Overview, error) {
	if m.overview != nil {
		return m.overview, nil
	}
	return &store.Overview{Assets: 4, Components: 12, Findings: 5, CriticalFindings: 2, ReadinessScore: 74}, nil
}

func (m *reportFormatMockStore) Assets(_ context.Context, tenant string) ([]store.Asset, error) {
	if m.assets != nil {
		return m.assets, nil
	}
	return []store.Asset{{HostUUID: "h-1", Hostname: "web-1", OSName: "linux", OSVersion: "24.04", LastSeen: time.Now()}}, nil
}

func (m *reportFormatMockStore) Findings(_ context.Context, _ int, _ string) ([]store.Finding, error) {
	return []store.Finding{
		{FindingID: "f-1", Title: "RSA 1024", PolicyRuleID: "JANUS-RSA", AssetRef: "/etc/ssl/cert.pem", Severity: 5},
		{FindingID: "f-2", Title: "SSH weak kex", PolicyRuleID: "JANUS-SSH", AssetRef: "sshd", Severity: 4},
	}, nil
}

func (m *reportFormatMockStore) ListComplianceExceptionsTenant(_ context.Context, _ string) ([]store.ComplianceException, error) {
	return m.exceptions, nil
}

func (m *reportFormatMockStore) CreateExportJob(_ context.Context, tenantID, format, requestedBy string) (*store.ExportJob, error) {
	m.createdJobs = append(m.createdJobs, format)
	m.job = &store.ExportJob{
		JobID: "job-rf-1", TenantID: tenantID, Format: format, RequestedBy: requestedBy,
		Status: "pending", CreatedAt: time.Now().UTC(),
	}
	return m.job, nil
}

func (m *reportFormatMockStore) ClaimNextExportJob(_ context.Context) (*store.ExportJob, error) {
	if m.job == nil || m.job.Status != "pending" {
		return nil, nil
	}
	copied := *m.job
	m.job.Status = "running"
	return &copied, nil
}

func (m *reportFormatMockStore) CompleteExportJob(_ context.Context, jobID string, body []byte, filename, contentType string) error {
	if m.job == nil || m.job.JobID != jobID {
		return errors.New("job not found")
	}
	m.job.Status = "completed"
	m.job.Body = body
	m.job.Filename = filename
	m.job.ContentType = contentType
	return nil
}

func (m *reportFormatMockStore) FailExportJob(_ context.Context, jobID, errMsg string) error {
	if m.job != nil {
		m.job.Status = "failed"
		m.job.Error = errMsg
	}
	return nil
}

func (m *reportFormatMockStore) GetExportJob(_ context.Context, tenantID, jobID string) (*store.ExportJob, error) {
	if m.job == nil || m.job.TenantID != tenantID || m.job.JobID != jobID {
		return nil, pgx.ErrNoRows
	}
	return m.job, nil
}

func (m *reportFormatMockStore) GetTenantPolicyState(_ context.Context, _ string) (*store.TenantPolicyState, error) {
	return nil, pgx.ErrNoRows
}

func (m *reportFormatMockStore) ListTenantPolicyProfiles(_ context.Context, _ string) ([]store.TenantPolicyProfile, error) {
	return nil, nil
}

func (m *reportFormatMockStore) GetTenantPolicyProfile(_ context.Context, _, _ string) (*store.TenantPolicyProfile, error) {
	return nil, pgx.ErrNoRows
}

func TestTrendsAndComplianceReportFormats(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	m := &reportFormatMockStore{
		handlerMockStore: &handlerMockStore{},
		snapshots: []store.PostureSnapshot{
			{SnapshotID: 1, TenantID: "tenant-a", CapturedAt: now.Add(-48 * time.Hour), Assets: 10, Components: 50, Findings: 20, CriticalFindings: 4, HighFindings: 6, MediumFindings: 7, LowFindings: 3, OpenMigrations: 2, StalledAgents: 1, ReadinessScore: 61},
			{SnapshotID: 2, TenantID: "tenant-a", CapturedAt: now.Add(-24 * time.Hour), Assets: 12, Components: 60, Findings: 15, CriticalFindings: 2, HighFindings: 5, MediumFindings: 6, LowFindings: 2, OpenMigrations: 1, StalledAgents: 0, ReadinessScore: 74},
		},
		exceptions: []store.ComplianceException{
			{ExceptionID: "ex-1", TenantID: "tenant-a", RuleID: "JANUS-RSA", Reason: "legacy appliance", Status: "active"},
		},
	}
	a := &API{store: m}

	// 1. CSV trend artifact structure and tenant/time-window parameters.
	body, filename, contentType, err := a.generateExportJob(ctx, &store.ExportJob{Format: "trends", TenantID: "tenant-a", JobID: "job-t"})
	if err != nil {
		t.Fatalf("generate trends export: %v", err)
	}
	if filename != "janus-posture-trends.csv" || contentType != "text/csv; charset=utf-8" {
		t.Fatalf("trends filename/contentType = %q %q", filename, contentType)
	}
	if m.lastSnapTenant != "tenant-a" || m.lastSnapLimit != 1000 {
		t.Fatalf("snapshots query tenant/limit = %q/%d", m.lastSnapTenant, m.lastSnapLimit)
	}
	wantSinceMin := time.Now().UTC().AddDate(0, 0, -90).Add(-time.Minute)
	wantSinceMax := time.Now().UTC().AddDate(0, 0, -90).Add(time.Minute)
	if m.lastSnapSince.Before(wantSinceMin) || m.lastSnapSince.After(wantSinceMax) {
		t.Fatalf("trends window since = %v, want near %v", m.lastSnapSince, wantSinceMin)
	}
	rows, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
	if err != nil || len(rows) != 3 || len(rows[0]) != 11 {
		t.Fatalf("trend CSV rows = %v err=%v", rows, err)
	}
	if rows[0][0] != "captured_at" || rows[0][1] != "readiness_score" || rows[1][1] != "61" || rows[2][1] != "74" || rows[1][2] != "10" || rows[2][4] != "15" {
		t.Fatalf("trend CSV values = %+v", rows)
	}

	// Empty tenant gets a valid header-only CSV, not an error.
	m.snapshots = nil
	emptyBody, err := a.buildTrendsCSV(ctx, "")
	if err != nil {
		t.Fatalf("empty trends CSV err: %v", err)
	}
	emptyRows, _ := csv.NewReader(strings.NewReader(string(emptyBody))).ReadAll()
	if len(emptyRows) != 1 || m.lastSnapTenant != "default" {
		t.Fatalf("empty trends CSV rows = %d tenant = %q", len(emptyRows), m.lastSnapTenant)
	}

	// Snapshot lookup failure fails the job rather than delivering empty fake data.
	m.snapErr = errors.New("db timeout")
	if _, _, _, err := a.generateExportJob(ctx, &store.ExportJob{Format: "trends", TenantID: "tenant-a"}); err == nil {
		t.Fatal("expected error when snapshot lookup fails")
	}
	m.snapErr = nil
	m.snapshots = []store.PostureSnapshot{
		{SnapshotID: 1, TenantID: "tenant-a", CapturedAt: now, Assets: 10, ReadinessScore: 61},
	}

	// 2. Compliance HTML report applies active exceptions and tenant overview.
	cBody, cName, cType, err := a.generateExportJob(ctx, &store.ExportJob{Format: "compliance", TenantID: "tenant-a", JobID: "job-c"})
	if err != nil {
		t.Fatalf("generate compliance export: %v", err)
	}
	if cName != "janus-compliance-report.html" || !strings.HasPrefix(cType, "text/html") {
		t.Fatalf("compliance filename/contentType = %q %q", cName, cType)
	}
	html := string(cBody)
	if !strings.Contains(html, "<h1>Janus CryptoBOM Compliance Report</h1>") || !strings.Contains(html, "74/100") {
		t.Fatalf("compliance HTML missing title/readiness: %s", html[:min(len(html), 400)])
	}
	// Critical sev-5 finding suppressed by active exception; remaining sev-4 high finding stays.
	if !strings.Contains(html, "Findings: 5 | Critical: 0 | High: 1") ||
		!strings.Contains(html, "<td>SSH weak kex</td>") || strings.Contains(html, "<td>RSA 1024</td>") {
		t.Fatalf("active compliance exception not reflected in summary/findings table")
	}

	// 3. Scheduled report body builder produces both new formats for email/webhook delivery.
	for _, tc := range []struct {
		format   string
		wantName string
		wantCT   string
	}{
		{"trends", "janus-posture-trends.csv", "text/csv; charset=utf-8"},
		{"compliance", "janus-compliance-report.html", "text/html; charset=utf-8"},
	} {
		b, name, ct, err := a.buildReportBody(ctx, &store.ReportSchedule{
			ScheduleID: "sched-rf-1", TenantID: "tenant-a", Name: "Weekly " + tc.format, Format: tc.format,
		})
		if err != nil || name != tc.wantName || ct != tc.wantCT || len(b) == 0 {
			t.Fatalf("buildReportBody(%s) = name=%q ct=%q len=%d err=%v", tc.format, name, ct, len(b), err)
		}
	}

	// 4. Schedule input normalization accepts new formats for webhook and email channels,
	// and still rejects unknown formats.
	for _, format := range []string{"trends", "compliance"} {
		sched, problem := normalizeReportScheduleInput(&reportScheduleInput{
			Name: "Scheduled " + format, Format: format, IntervalHours: 24, WebhookURL: "https://siem.example.com/hook",
		}, nil)
		if problem != "" || sched.Format != format || sched.DeliveryChannel != "webhook" {
			t.Fatalf("webhook schedule input %s = %+v problem=%q", format, sched, problem)
		}
		sched, problem = normalizeReportScheduleInput(&reportScheduleInput{
			Name: "Email " + format, Format: format, IntervalHours: 168, DeliveryChannel: "email",
			RouteID: "route-mail-1", EmailTo: "audit@example.com",
		}, nil)
		if problem != "" || sched.Format != format || sched.DeliveryChannel != "email" || sched.EmailTo != "audit@example.com" {
			t.Fatalf("email schedule input %s = %+v problem=%q", format, sched, problem)
		}
	}
	if _, problem := normalizeReportScheduleInput(&reportScheduleInput{
		Name: "Bad", Format: "xlsx", WebhookURL: "https://siem.example.com/hook",
	}, nil); problem == "" || !strings.Contains(problem, "trends") || !strings.Contains(problem, "compliance") {
		t.Fatalf("invalid format problem = %q", problem)
	}
}

func TestTrendsAndComplianceAsyncExportLifecycleAndHTTPQueue(t *testing.T) {
	ctx := context.Background()
	m := &reportFormatMockStore{
		handlerMockStore: &handlerMockStore{},
		snapshots: []store.PostureSnapshot{
			{SnapshotID: 1, CapturedAt: time.Now().UTC(), ReadinessScore: 80, Assets: 3},
		},
	}
	a := &API{store: m}

	for _, format := range []string{"trends", "compliance"} {
		m.createdJobs = nil
		req := httptest.NewRequest(http.MethodPost, "/api/exports", strings.NewReader(`{"format":"`+format+`"}`))
		req = req.WithContext(context.WithValue(req.Context(), TenantContextKey, "tenant-a"))
		req = req.WithContext(context.WithValue(req.Context(), UserContextKey, "analyst-1"))
		rec := httptest.NewRecorder()
		a.exports(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("POST /api/exports %s status = %d body=%s", format, rec.Code, rec.Body.String())
		}
		if len(m.createdJobs) != 1 || m.createdJobs[0] != format {
			t.Fatalf("created jobs = %v", m.createdJobs)
		}

		handled, err := a.ProcessNextExportJob(ctx)
		if err != nil || !handled {
			t.Fatalf("ProcessNextExportJob handled=%v err=%v", handled, err)
		}
		if m.job.Status != "completed" || len(m.job.Body) == 0 {
			t.Fatalf("job after worker status=%q bodyLen=%d err=%q", m.job.Status, len(m.job.Body), m.job.Error)
		}

		// Download via GET /api/exports/{id}/download as owning tenant.
		dlReq := httptest.NewRequest(http.MethodGet, "/api/exports/job-rf-1/download", nil)
		dlReq = dlReq.WithContext(context.WithValue(dlReq.Context(), TenantContextKey, "tenant-a"))
		dlRec := httptest.NewRecorder()
		a.exportJobItem(dlRec, dlReq)
		if dlRec.Code != http.StatusOK || dlRec.Body.Len() == 0 {
			t.Fatalf("download status=%d len=%d", dlRec.Code, dlRec.Body.Len())
		}
		if !strings.Contains(dlRec.Header().Get("Content-Disposition"), m.job.Filename) {
			t.Fatalf("download Content-Disposition = %q filename=%q", dlRec.Header().Get("Content-Disposition"), m.job.Filename)
		}
		if dlRec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("download Cache-Control = %q", dlRec.Header().Get("Cache-Control"))
		}

		// Cross-tenant download blocked (404).
		otherReq := httptest.NewRequest(http.MethodGet, "/api/exports/job-rf-1/download", nil)
		otherReq = otherReq.WithContext(context.WithValue(otherReq.Context(), TenantContextKey, "tenant-b"))
		otherRec := httptest.NewRecorder()
		a.exportJobItem(otherRec, otherReq)
		if otherRec.Code != http.StatusNotFound {
			t.Fatalf("cross-tenant download status = %d, want 404", otherRec.Code)
		}
	}

	// Invalid format still rejected with 400 listing new formats.
	req := httptest.NewRequest(http.MethodPost, "/api/exports", strings.NewReader(`{"format":"docx"}`))
	req = req.WithContext(context.WithValue(req.Context(), TenantContextKey, "tenant-a"))
	rec := httptest.NewRecorder()
	a.exports(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "trends") || !strings.Contains(rec.Body.String(), "compliance") {
		t.Fatalf("invalid format response = %d %s", rec.Code, rec.Body.String())
	}
}
