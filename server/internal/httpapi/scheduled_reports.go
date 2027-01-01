package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/webhooksign"
)

// Scheduled tenant reports (JT-044): each schedule periodically generates a
// tenant-scoped report (executive JSON summary or existing export formats)
// and delivers it to a signed webhook target.

var reportScheduleFormats = map[string]bool{
	"json":      true,
	"csv":       true,
	"sarif":     true,
	"cyclonedx": true,
	"siem":      true,
	"ocsf":      true,
	"cef":       true,
}

type reportScheduleInput struct {
	Name          string `json:"name"`
	Format        string `json:"format"`
	IntervalHours int    `json:"interval_hours"`
	WebhookURL    string `json:"webhook_url"`
	SecretToken   string `json:"secret_token"`
	Enabled       *bool  `json:"enabled"`
}

func normalizeReportScheduleInput(in *reportScheduleInput, existing *store.ReportSchedule) (*store.ReportSchedule, string) {
	out := &store.ReportSchedule{}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 120 {
		return nil, "name is required and must be at most 120 characters"
	}
	if strings.ContainsAny(name, "\r\n") {
		return nil, "name must not contain control characters"
	}
	format := strings.ToLower(strings.TrimSpace(in.Format))
	if format == "" {
		if existing != nil && existing.Format != "" {
			format = existing.Format
		} else {
			format = "json"
		}
	}
	if !reportScheduleFormats[format] {
		return nil, "format must be json, csv, sarif, cyclonedx, siem, ocsf or cef"
	}
	interval := in.IntervalHours
	if interval == 0 && existing != nil {
		interval = existing.IntervalHours
	}
	if interval == 0 {
		interval = 24
	}
	if interval < 1 || interval > 720 {
		return nil, "interval_hours must be between 1 and 720"
	}
	webhookURL := strings.TrimSpace(in.WebhookURL)
	if webhookURL == "" {
		return nil, "webhook_url is required"
	}
	if err := validateWebhookURL(webhookURL); err != nil {
		return nil, "webhook_url rejected: " + err.Error()
	}
	if len(in.SecretToken) > 256 || strings.ContainsAny(in.SecretToken, "\r\n") {
		return nil, "secret_token must be at most 256 characters without control characters"
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	} else if existing != nil {
		enabled = existing.Enabled
	}
	out.Name = name
	out.Format = format
	out.IntervalHours = interval
	out.WebhookURL = webhookURL
	out.SecretToken = in.SecretToken
	out.Enabled = enabled
	return out, ""
}

func maskReportSchedule(s *store.ReportSchedule) {
	if s == nil {
		return
	}
	s.HasSecret = s.SecretToken != ""
	s.SecretToken = ""
}

func (a *API) reportSchedules(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListReportSchedules(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.ReportSchedule{}
		}
		for i := range list {
			maskReportSchedule(&list[i])
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		if a.rejectDisabledFeature(w, r, "scheduled_reports") {
			return
		}
		var in reportScheduleInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		sched, msg := normalizeReportScheduleInput(&in, nil)
		if msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		sched.TenantID = tenant
		sched.CreatedBy = auditActor(r)
		sched.NextRunAt = time.Now().UTC().Add(time.Duration(sched.IntervalHours) * time.Hour)
		created, err := a.store.CreateReportSchedule(r.Context(), sched)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: sched.CreatedBy,
			Action:   "REPORT_SCHEDULE_CREATE",
			Details:  fmt.Sprintf("tenant=%s schedule_id=%s name=%s format=%s interval_hours=%d", tenant, created.ScheduleID, created.Name, created.Format, created.IntervalHours),
		})
		maskReportSchedule(created)
		writeJSON(w, http.StatusCreated, created)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *API) reportScheduleItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/reports/schedules/")
	if strings.HasSuffix(rest, "/run") {
		a.runReportScheduleNow(w, r, strings.TrimSuffix(rest, "/run"))
		return
	}
	if rest == "" || strings.Contains(rest, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "report schedule not found"})
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	switch r.Method {
	case http.MethodGet:
		sched, err := a.store.GetReportSchedule(r.Context(), tenant, rest)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "report schedule not found"})
				return
			}
			writeError(w, err)
			return
		}
		maskReportSchedule(sched)
		writeJSON(w, http.StatusOK, sched)
	case http.MethodPut:
		if !requireWriteRole(w, r) {
			return
		}
		if a.rejectDisabledFeature(w, r, "scheduled_reports") {
			return
		}
		existing, err := a.store.GetReportSchedule(r.Context(), tenant, rest)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "report schedule not found"})
				return
			}
			writeError(w, err)
			return
		}
		var in reportScheduleInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		updated, msg := normalizeReportScheduleInput(&in, existing)
		if msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		updated.TenantID = tenant
		updated.ScheduleID = rest
		saved, err := a.store.UpdateReportSchedule(r.Context(), updated)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "report schedule not found"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "REPORT_SCHEDULE_UPDATE",
			Details:  fmt.Sprintf("tenant=%s schedule_id=%s name=%s format=%s interval_hours=%d enabled=%t", tenant, saved.ScheduleID, saved.Name, saved.Format, saved.IntervalHours, saved.Enabled),
		})
		maskReportSchedule(saved)
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		ok, err := a.store.DeleteReportSchedule(r.Context(), tenant, rest)
		if err != nil {
			writeError(w, err)
			return
		}
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "report schedule not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "REPORT_SCHEDULE_DELETE",
			Details:  fmt.Sprintf("tenant=%s schedule_id=%s", tenant, rest),
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "schedule_id": rest})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *API) runReportScheduleNow(w http.ResponseWriter, r *http.Request, scheduleID string) {
	if a.rejectDisabledFeature(w, r, "scheduled_reports") {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	if scheduleID == "" || strings.Contains(scheduleID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "report schedule not found"})
		return
	}
	sched, err := a.store.GetReportSchedule(r.Context(), tenant, scheduleID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "report schedule not found"})
			return
		}
		writeError(w, err)
		return
	}
	status := "delivered"
	errMsg := ""
	if err := a.deliverReportSchedule(r.Context(), sched); err != nil {
		status = "failed"
		errMsg = sanitizeReportDeliveryError(err, sched.WebhookURL)
	} else {
		errMsg = ""
	}
	now := time.Now().UTC()
	if err := a.store.RecordReportScheduleResult(r.Context(), tenant, sched.ScheduleID, status, errMsg, now); err != nil {
		slog.Warn("record report schedule result failed", "schedule_id", sched.ScheduleID, "error", err)
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "REPORT_SCHEDULE_RUN",
		Details:  fmt.Sprintf("tenant=%s schedule_id=%s format=%s status=%s", tenant, sched.ScheduleID, sched.Format, status),
	})
	if status != "delivered" {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"schedule_id": sched.ScheduleID,
			"status":      status,
			"error":       errMsg,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schedule_id": sched.ScheduleID,
		"status":      status,
	})
}

func sanitizeReportDeliveryError(err error, webhookURL string) string {
	msg := err.Error()
	if webhookURL != "" {
		msg = strings.ReplaceAll(msg, webhookURL, "<webhook_url>")
	}
	if len(msg) > 400 {
		msg = msg[:400]
	}
	return msg
}

func (a *API) buildReportBody(ctx context.Context, sched *store.ReportSchedule) ([]byte, string, error) {
	tenant := sched.TenantID
	if tenant == "" {
		tenant = "default"
	}
	if sched.Format == "json" {
		overview, err := a.store.Overview(ctx, tenant)
		if err != nil {
			return nil, "", fmt.Errorf("build report overview: %w", err)
		}
		doc := map[string]any{
			"report_type":  "janus_posture_summary",
			"generated_at": time.Now().UTC(),
			"tenant_id":    tenant,
			"schedule_id":  sched.ScheduleID,
			"name":         sched.Name,
			"overview":     overview,
		}
		body, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, "", err
		}
		return body, "application/json", nil
	}
	job := &store.ExportJob{Format: sched.Format, TenantID: tenant}
	body, _, contentType, err := a.generateExportJob(ctx, job)
	if err != nil {
		return nil, "", err
	}
	return body, contentType, nil
}

func (a *API) deliverReportSchedule(ctx context.Context, sched *store.ReportSchedule) error {
	if sched == nil {
		return errors.New("nil report schedule")
	}
	if err := validateWebhookURL(sched.WebhookURL); err != nil {
		return fmt.Errorf("webhook_url rejected: %w", err)
	}
	body, contentType, err := a.buildReportBody(ctx, sched)
	if err != nil {
		return err
	}
	deliverCtx, cancel := context.WithTimeout(ctx, webhookDeliveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(deliverCtx, http.MethodPost, sched.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build report delivery request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Janus-Event", "janus.report")
	req.Header.Set("X-Janus-Report-Schedule", sched.ScheduleID)
	req.Header.Set("X-Janus-Report-Format", sched.Format)
	if sched.SecretToken != "" {
		req.Header.Set("X-Janus-Token", sched.SecretToken)
		req.Header.Set("X-Janus-Signature", webhooksign.Sign(sched.SecretToken, body))
	}
	client := netguard.NewSafeClient(webhookDeliveryTimeout)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("report delivery request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("report webhook returned status %d", resp.StatusCode)
	}
	return nil
}

// ProcessDueReportSchedules claims due tenant schedules and delivers each.
// Returns the number of schedules processed; delivery failures are recorded on
// the schedule row and do not abort the batch.
func (a *API) ProcessDueReportSchedules(ctx context.Context) (int, error) {
	schedules, err := a.store.ClaimDueReportSchedules(ctx, 10)
	if err != nil {
		return 0, err
	}
	processed := 0
	for i := range schedules {
		if ctx.Err() != nil {
			break
		}
		s := &schedules[i]
		processed++
		status := "delivered"
		errMsg := ""
		if err := a.deliverReportSchedule(ctx, s); err != nil {
			status = "failed"
			errMsg = sanitizeReportDeliveryError(err, s.WebhookURL)
			slog.Warn("scheduled report delivery failed", "schedule_id", s.ScheduleID, "tenant", s.TenantID, "error", errMsg)
		}
		if err := a.store.RecordReportScheduleResult(ctx, s.TenantID, s.ScheduleID, status, errMsg, time.Now().UTC()); err != nil {
			slog.Warn("record report schedule result failed", "schedule_id", s.ScheduleID, "error", err)
		}
	}
	return processed, nil
}

// RunReportWorker polls for due tenant report schedules until ctx is done.
func RunReportWorker(ctx context.Context, api *API, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for {
				if ctx.Err() != nil {
					return
				}
				processed, err := api.ProcessDueReportSchedules(ctx)
				if err != nil {
					if ctx.Err() == nil {
						slog.Warn("scheduled report worker error", "error", err)
					}
					break
				}
				if processed == 0 {
					break
				}
			}
		}
	}
}
