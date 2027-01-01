package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Live-DB check that trend and compliance formats persist in report_schedules
// and export_jobs (no schema constraint blocks them), and that the 90-day
// trend window query returns chronological tenant-isolated snapshot points.
func TestTrendAndComplianceReportFormatsLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("rptfmt-live-%d", time.Now().UnixNano())
	other := tenant + "-other"
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM report_schedules WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM export_jobs WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM posture_snapshots WHERE tenant_id IN ($1,$2)`, tenant, other)
	})

	for _, f := range []string{"trends", "compliance"} {
		s, err := pg.CreateReportSchedule(ctx, &ReportSchedule{
			TenantID: tenant, Name: "Live " + f, Format: f, IntervalHours: 24,
			WebhookURL: "https://siem.example.com/report-hook", Enabled: true, CreatedBy: "live-test",
		})
		if err != nil || s.Format != f || s.ScheduleID == "" {
			t.Fatalf("CreateReportSchedule %s = %+v err=%v", f, s, err)
		}
		got, err := pg.GetReportSchedule(ctx, tenant, s.ScheduleID)
		if err != nil || got == nil || got.Format != f {
			t.Fatalf("GetReportSchedule %s = %+v err=%v", f, got, err)
		}
	}

	jobT, err := pg.CreateExportJob(ctx, tenant, "trends", "live-tester")
	if err != nil || jobT.Format != "trends" {
		t.Fatalf("CreateExportJob trends = %+v err=%v", jobT, err)
	}
	jobC, err := pg.CreateExportJob(ctx, tenant, "compliance", "live-tester")
	if err != nil || jobC.Format != "compliance" {
		t.Fatalf("CreateExportJob compliance = %+v err=%v", jobC, err)
	}
	csvBody := []byte("captured_at,readiness_score\n2027-01-01T00:00:00Z,75\n")
	htmlBody := []byte("<h1>Janus CryptoBOM Compliance Report</h1>")

	// State-machine guard: CompleteExportJob only applies to running (claimed) jobs.
	if err := pg.CompleteExportJob(ctx, jobC.JobID, htmlBody, "janus-compliance-report.html", "text/html; charset=utf-8"); err != nil {
		t.Fatalf("CompleteExportJob unclaimed guard call: %v", err)
	}
	if pre, err := pg.GetExportJob(ctx, tenant, jobC.JobID); err != nil || pre.Status != "pending" {
		t.Fatalf("unclaimed job must stay pending, got %+v err=%v", pre, err)
	}
	// Mark our two specific jobs running (scoped by job_id so unrelated pending jobs on a shared DB are untouched).
	if _, err := pg.pool.Exec(ctx, `UPDATE export_jobs SET status='running', started_at=now() WHERE job_id IN ($1,$2)`, jobT.JobID, jobC.JobID); err != nil {
		t.Fatalf("mark running: %v", err)
	}
	if err := pg.CompleteExportJob(ctx, jobT.JobID, csvBody, "janus-posture-trends.csv", "text/csv; charset=utf-8"); err != nil {
		t.Fatalf("CompleteExportJob trends: %v", err)
	}
	if err := pg.CompleteExportJob(ctx, jobC.JobID, htmlBody, "janus-compliance-report.html", "text/html; charset=utf-8"); err != nil {
		t.Fatalf("CompleteExportJob compliance: %v", err)
	}
	gotC, err := pg.GetExportJob(ctx, tenant, jobC.JobID)
	if err != nil || gotC.Status != "completed" || string(gotC.Body) != string(htmlBody) || gotC.ContentType != "text/html; charset=utf-8" {
		t.Fatalf("completed compliance job round-trip = %+v err=%v", gotC, err)
	}
	// Cross-tenant isolation on job read.
	if _, err := pg.GetExportJob(ctx, other, jobT.JobID); err == nil {
		t.Fatal("cross-tenant export job read must not succeed")
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, row := range []struct {
		tenant   string
		captured time.Time
		score    int
	}{
		{tenant, now.Add(-100 * 24 * time.Hour), 50}, // outside 90d window
		{tenant, now.Add(-48 * time.Hour), 60},
		{tenant, now.Add(-24 * time.Hour), 72},
		{other, now.Add(-12 * time.Hour), 99},
	} {
		if _, err := pg.pool.Exec(ctx, `INSERT INTO posture_snapshots
(tenant_id, captured_at, assets, components, findings, readiness_score)
VALUES ($1,$2,10,20,5,$3)`, row.tenant, row.captured, row.score); err != nil {
			t.Fatalf("insert snapshot: %v", err)
		}
	}
	pts, err := pg.ListPostureSnapshots(ctx, tenant, now.AddDate(0, 0, -90), 1000)
	if err != nil || len(pts) != 2 {
		t.Fatalf("90d snapshots len = %d err=%v, want 2", len(pts), err)
	}
	if pts[0].ReadinessScore != 60 || pts[1].ReadinessScore != 72 || pts[0].CapturedAt.After(pts[1].CapturedAt) {
		t.Fatalf("chronological snapshot order/content = %+v", pts)
	}
}
