package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

var validExportJobFormats = map[string]bool{
	"cyclonedx":  true,
	"csv":        true,
	"sarif":      true,
	"siem":       true,
	"ocsf":       true,
	"cef":        true,
	"pdf":        true,
	"trends":     true,
	"compliance": true,
}

func exportJobDefaultType(format string) (filename, contentType string) {
	switch format {
	case "pdf":
		return "janus-posture-summary.pdf", "application/pdf"
	case "trends":
		return "janus-posture-trends.csv", "text/csv; charset=utf-8"
	case "compliance":
		return "janus-compliance-report.html", "text/html; charset=utf-8"
	case "cyclonedx":
		return "janus-cbom.cdx.json", "application/vnd.cyclonedx+json"
	case "csv":
		return "janus-findings.csv", "text/csv"
	case "sarif":
		return "janus-findings.sarif", "application/sarif+json"
	case "siem":
		return "janus-siem.jsonl", "application/x-ndjson"
	case "ocsf":
		return "janus-ocsf.jsonl", "application/x-ndjson"
	case "cef":
		return "janus-findings.cef", "text/plain; charset=utf-8"
	default:
		return "janus-export.bin", "application/octet-stream"
	}
}

// exports handles POST /api/exports (create async export job) and
// GET /api/exports (list caller-tenant jobs metadata).
func (a *API) exports(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		if a.rejectDisabledFeature(w, r, "async_exports") {
			return
		}
		var body struct {
			Format string `json:"format"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		format := strings.ToLower(strings.TrimSpace(body.Format))
		if !validExportJobFormats[format] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "format must be one of cyclonedx, csv, sarif, siem, ocsf, cef, pdf, trends or compliance"})
			return
		}
		tenant := TenantFromContext(r.Context())
		actor := auditActor(r)
		job, err := a.store.CreateExportJob(r.Context(), tenant, format, actor)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "EXPORT_JOB_CREATE",
			Details:  fmt.Sprintf("tenant=%s job_id=%s format=%s", tenant, job.JobID, job.Format),
		})
		writeJSON(w, http.StatusAccepted, job)
	case http.MethodGet:
		limit := 50
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 200 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 200"})
				return
			}
			limit = n
		}
		tenant := TenantFromContext(r.Context())
		jobs, err := a.store.ListExportJobs(r.Context(), tenant, limit)
		if err != nil {
			writeError(w, err)
			return
		}
		if jobs == nil {
			jobs = []store.ExportJob{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(jobs)))
		writeJSON(w, http.StatusOK, jobs)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// exportJobItem handles GET /api/exports/{job_id} and
// GET /api/exports/{job_id}/download.
func (a *API) exportJobItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/exports/")
	download := false
	if strings.HasSuffix(rest, "/download") {
		download = true
		rest = strings.TrimSuffix(rest, "/download")
	}
	if rest == "" || strings.Contains(rest, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "export job not found"})
		return
	}
	tenant := TenantFromContext(r.Context())
	job, err := a.store.GetExportJob(r.Context(), tenant, rest)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "export job not found"})
			return
		}
		writeError(w, err)
		return
	}
	if !download {
		writeJSON(w, http.StatusOK, job)
		return
	}
	if job.Status != "completed" {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": fmt.Sprintf("export job is %s, not ready for download", job.Status),
		})
		return
	}
	contentType := job.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	filename := job.Filename
	if filename == "" {
		filename = job.JobID + ".bin"
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "EXPORT_JOB_DOWNLOAD",
		Details:  fmt.Sprintf("tenant=%s job_id=%s format=%s filename=%s", tenant, job.JobID, job.Format, filename),
	})
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Export-Job-ID", job.JobID)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(job.Body)
}

// captureResponseWriter captures an existing export handler's response.
type captureResponseWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *captureResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *captureResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *captureResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(p)
}

// generateExportJob reuses the synchronous export handlers to render a job's
// artifact for its tenant.
func (a *API) generateExportJob(ctx context.Context, job *store.ExportJob) ([]byte, string, string, error) {
	ctx = context.WithValue(ctx, TenantContextKey, job.TenantID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/api/export/"+job.Format, nil)
	if err != nil {
		return nil, "", "", err
	}
	rec := &captureResponseWriter{header: make(http.Header)}
	if job.Format == "pdf" {
		body, contentType, pdfErr := a.buildPosturePDF(ctx, job.TenantID, job.JobID)
		if pdfErr != nil {
			return nil, "", "", pdfErr
		}
		filename, _ := exportJobDefaultType("pdf")
		return body, filename, contentType, nil
	}
	if job.Format == "trends" {
		body, trErr := a.buildTrendsCSV(ctx, job.TenantID)
		if trErr != nil {
			return nil, "", "", trErr
		}
		filename, contentType := exportJobDefaultType("trends")
		return body, filename, contentType, nil
	}
	switch job.Format {
	case "cyclonedx":
		a.exportCycloneDX(rec, req)
	case "csv":
		a.exportCSV(rec, req)
	case "sarif":
		a.exportSARIF(rec, req)
	case "siem":
		a.exportSIEM(rec, req)
	case "ocsf":
		a.exportOCSF(rec, req)
	case "cef":
		a.exportCEF(rec, req)
	case "compliance":
		a.complianceReport(rec, req)
	default:
		return nil, "", "", fmt.Errorf("unsupported export format %q", job.Format)
	}
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	if rec.status < 200 || rec.status >= 300 {
		return nil, "", "", fmt.Errorf("export generation returned HTTP %d", rec.status)
	}
	filename, contentType := exportJobDefaultType(job.Format)
	if ct := rec.Header().Get("Content-Type"); ct != "" {
		contentType = ct
	}
	if cd := rec.Header().Get("Content-Disposition"); strings.Contains(cd, "filename=") {
		cd = strings.TrimPrefix(cd, "attachment; ")
		for _, part := range strings.Split(cd, ";") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "filename=") {
				candidate := strings.Trim(strings.TrimPrefix(part, "filename="), `"`)
				if candidate != "" {
					filename = candidate
				}
			}
		}
	}
	return rec.body.Bytes(), filename, contentType, nil
}

// ProcessNextExportJob claims and processes one pending export job. It
// returns (handled, error); handled is false when the queue is empty.
func (a *API) ProcessNextExportJob(ctx context.Context) (bool, error) {
	job, err := a.store.ClaimNextExportJob(ctx)
	if err != nil {
		return false, err
	}
	if job == nil {
		return false, nil
	}
	body, filename, contentType, genErr := a.generateExportJob(ctx, job)
	if genErr != nil {
		if err := a.store.FailExportJob(ctx, job.JobID, genErr.Error()); err != nil {
			slog.Warn("mark export job failed", "job_id", job.JobID, "error", err)
		}
		slog.Warn("export job failed", "job_id", job.JobID, "format", job.Format, "error", genErr)
		return true, nil
	}
	if err := a.store.CompleteExportJob(ctx, job.JobID, body, filename, contentType); err != nil {
		return true, err
	}
	return true, nil
}

// RunExportWorker polls for pending tenant export jobs until ctx is done.
func RunExportWorker(ctx context.Context, api *API, interval time.Duration) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for {
				handled, err := api.ProcessNextExportJob(ctx)
				if err != nil {
					slog.Warn("export worker error", "error", err)
					break
				}
				if !handled {
					break
				}
			}
			if err := api.store.PruneExpiredExportJobs(ctx); err != nil {
				slog.Warn("prune export jobs failed", "error", err)
			}
		}
	}
}
