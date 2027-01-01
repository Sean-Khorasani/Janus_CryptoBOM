package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Live-DB smoke for schema 68 scheduled reports: tenant isolation, secret
// preservation/stripping, due claiming and DSAR purge. Skips unless
// JANUS_TEST_DATABASE_URL is set.
func TestReportSchedulesStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := "reports-live-acme"
	other := "reports-live-beta"
	cleanup := func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM report_schedules WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	}
	cleanup()
	t.Cleanup(cleanup)
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: "Reports Live"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: other, Name: "Reports Other"}); err != nil {
		t.Fatalf("create other tenant: %v", err)
	}

	created, err := pg.CreateReportSchedule(ctx, &ReportSchedule{
		TenantID: tenant, Name: "Weekly CSV", Format: "csv", IntervalHours: 6,
		WebhookURL: "https://siem.example.com/reports", SecretToken: "live-secret",
		Enabled: true, NextRunAt: time.Now().UTC().Add(-time.Minute), CreatedBy: "op-live",
	})
	if err != nil {
		t.Fatalf("create report schedule: %v", err)
	}
	if created.ScheduleID == "" || !created.HasSecret || created.SecretToken != "live-secret" {
		t.Fatalf("created schedule = %+v", created)
	}
	if _, err := pg.GetReportSchedule(ctx, other, created.ScheduleID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err = %v, want ErrNoRows", err)
	}
	listOther, err := pg.ListReportSchedules(ctx, other)
	if err != nil || len(listOther) != 0 {
		t.Fatalf("other tenant list = %v err=%v", listOther, err)
	}
	list, err := pg.ListReportSchedules(ctx, tenant)
	if err != nil || len(list) != 1 || list[0].ScheduleID != created.ScheduleID || !list[0].HasSecret {
		t.Fatalf("tenant list = %+v err=%v", list, err)
	}

	// Blank secret preserves the stored secret; interval change reschedules.
	updated, err := pg.UpdateReportSchedule(ctx, &ReportSchedule{
		TenantID: tenant, ScheduleID: created.ScheduleID, Name: "Weekly PDF",
		Format: "pdf", IntervalHours: 12, WebhookURL: "https://siem.example.com/v2",
		SecretToken: "", Enabled: true,
	})
	if err != nil {
		t.Fatalf("update schedule: %v", err)
	}
	got, err := pg.GetReportSchedule(ctx, tenant, created.ScheduleID)
	if err != nil {
		t.Fatalf("get after update: %v", err)
	}
	if updated.Name != "Weekly PDF" || got.SecretToken != "live-secret" || !got.HasSecret ||
		got.Format != "pdf" || got.IntervalHours != 12 || !got.NextRunAt.After(time.Now().UTC()) ||
		got.DeliveryChannel != "webhook" {
		t.Fatalf("updated schedule = %+v stored=%+v", updated, got)
	}

	// Email delivery schedule (schema 112) round-trips channel, route and recipients.
	emailCreated, err := pg.CreateReportSchedule(ctx, &ReportSchedule{
		TenantID: tenant, Name: "Daily email PDF", Format: "pdf", IntervalHours: 24,
		DeliveryChannel: "email", RouteID: "route-email-live", EmailTo: "soc@example.com, lead@example.com",
		Enabled: true, NextRunAt: time.Now().UTC().Add(-time.Minute), CreatedBy: "op-live",
	})
	if err != nil || emailCreated.DeliveryChannel != "email" || emailCreated.RouteID != "route-email-live" ||
		emailCreated.EmailTo != "soc@example.com, lead@example.com" || emailCreated.WebhookURL != "" {
		t.Fatalf("create email schedule = %+v err=%v", emailCreated, err)
	}
	// Switching it back to webhook via Update clears route_id/email_to and keeps stored secret.
	emailUpdated, err := pg.UpdateReportSchedule(ctx, &ReportSchedule{
		TenantID: tenant, ScheduleID: emailCreated.ScheduleID, Name: "Daily email PDF",
		Format: "csv", DeliveryChannel: "webhook", WebhookURL: "https://siem.example.com/mail-hook",
		Enabled: true,
	})
	if err != nil || emailUpdated.DeliveryChannel != "webhook" || emailUpdated.RouteID != "" ||
		emailUpdated.EmailTo != "" || emailUpdated.WebhookURL != "https://siem.example.com/mail-hook" {
		t.Fatalf("switch email schedule to webhook = %+v err=%v", emailUpdated, err)
	}
	// Switch back to email (default secret_token = "" preserves stored).
	if _, err := pg.UpdateReportSchedule(ctx, &ReportSchedule{
		TenantID: tenant, ScheduleID: emailCreated.ScheduleID, Name: "Daily email PDF",
		Format: "pdf", DeliveryChannel: "email", RouteID: "route-email-live", EmailTo: "soc@example.com",
		Enabled: true,
	}); err != nil {
		t.Fatalf("switch back to email: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE report_schedules SET next_run_at = now() - interval '2 minutes' WHERE schedule_id::text=$1`, emailCreated.ScheduleID); err != nil {
		t.Fatalf("make email schedule due: %v", err)
	}

	// Due claim returns the secret for delivery, advances next_run_at, and is
	// not claimable twice.
	if _, err := pg.pool.Exec(ctx, `UPDATE report_schedules SET next_run_at = now() - interval '1 minute' WHERE schedule_id::text=$1`, created.ScheduleID); err != nil {
		t.Fatalf("make due: %v", err)
	}
	claimed, err := pg.ClaimDueReportSchedules(ctx, 100)
	if err != nil {
		t.Fatalf("claim due: %v", err)
	}
	var found, foundEmail *ReportSchedule
	for i := range claimed {
		if claimed[i].ScheduleID == created.ScheduleID && claimed[i].TenantID == tenant {
			found = &claimed[i]
		}
		if claimed[i].ScheduleID == emailCreated.ScheduleID && claimed[i].TenantID == tenant {
			foundEmail = &claimed[i]
		}
	}
	if found == nil || found.SecretToken != "live-secret" || !found.NextRunAt.After(time.Now().UTC()) ||
		found.DeliveryChannel != "webhook" {
		t.Fatalf("claimed schedule = %+v", found)
	}
	if foundEmail == nil || foundEmail.DeliveryChannel != "email" || foundEmail.RouteID != "route-email-live" ||
		foundEmail.EmailTo != "soc@example.com" || !foundEmail.NextRunAt.After(time.Now().UTC()) {
		t.Fatalf("claimed email schedule missing/mismatched = %+v", foundEmail)
	}
	again, err := pg.ClaimDueReportSchedules(ctx, 100)
	if err != nil {
		t.Fatalf("claim again: %v", err)
	}
	for i := range again {
		if (again[i].ScheduleID == created.ScheduleID || again[i].ScheduleID == emailCreated.ScheduleID) && again[i].TenantID == tenant {
			t.Fatalf("schedule claimed twice: %+v", again[i])
		}
	}
	ranAt := time.Now().UTC()
	if err := pg.RecordReportScheduleResult(ctx, tenant, created.ScheduleID, "failed", "webhook returned 500", ranAt); err != nil {
		t.Fatalf("record result: %v", err)
	}
	got, err = pg.GetReportSchedule(ctx, tenant, created.ScheduleID)
	if err != nil || got.LastStatus != "failed" || got.LastError != "webhook returned 500" || got.LastRunAt == nil {
		t.Fatalf("recorded schedule = %+v err=%v", got, err)
	}

	// DSAR export includes the schedule without secret_token; purge deletes it.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.ReportSchedules, &rows); err != nil {
		t.Fatalf("decode exported schedules: %v (%s)", err, string(exp.ReportSchedules))
	}
	if len(rows) != 2 {
		t.Fatalf("exported schedules = %+v", rows)
	}
	seenExportedIDs := map[string]bool{}
	for _, row := range rows {
		seenExportedIDs[fmt.Sprint(row["schedule_id"])] = true
		if _, present := row["secret_token"]; present {
			t.Fatalf("DSAR export leaked secret_token: %+v", row)
		}
		if row["schedule_id"] == emailCreated.ScheduleID && row["delivery_channel"] != "email" {
			t.Fatalf("exported email schedule delivery_channel = %+v", row)
		}
	}
	if !seenExportedIDs[created.ScheduleID] || !seenExportedIDs[emailCreated.ScheduleID] {
		t.Fatalf("exported schedule IDs missing: %+v", seenExportedIDs)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if counts["report_schedules"] != 2 {
		t.Fatalf("purge counts = %+v", counts)
	}
	if _, err := pg.GetReportSchedule(ctx, tenant, created.ScheduleID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("get after purge err = %v, want ErrNoRows", err)
	}
	if _, err := pg.GetReportSchedule(ctx, tenant, emailCreated.ScheduleID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("get email after purge err = %v, want ErrNoRows", err)
	}
}
