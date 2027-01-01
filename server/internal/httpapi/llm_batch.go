package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/llm"
	"github.com/janus-cbom/janus/server/internal/store"
)

// maxBatchFindings caps a single batch so an "all" scope cannot fan out into an
// unbounded number of LLM calls.
const maxBatchFindings = 500

// defaultLLMBatchTTL bounds how long durable batch metadata/items are retained
// when no TTL is configured.
const defaultLLMBatchTTL = 7 * 24 * time.Hour

type batchAnalyzeRequest struct {
	FindingIDs []string `json:"finding_ids"`
	Filter     *struct {
		SeverityGte int32  `json:"severity_gte"`
		Status      string `json:"status"`
		Algorithm   string `json:"algorithm"`
		HostUUID    string `json:"host_uuid"`
		Scope       string `json:"scope"` // all | all_critical
	} `json:"filter"`
	JobType string `json:"job_type"`
	Force   bool   `json:"force"`
}

func llmBatchSummaryStatus(b *store.LLMBatch) string {
	if b.Status != "" {
		return b.Status
	}
	if b.CancelRequested {
		if b.Running > 0 {
			return "cancelling"
		}
		return "cancelled"
	}
	if b.Running > 0 {
		return "running"
	}
	if b.Queued > 0 {
		return "queued"
	}
	if b.Failed > 0 && b.Completed > 0 {
		return "partial"
	}
	if b.Failed > 0 {
		return "failed"
	}
	return "completed"
}

func llmBatchResponse(b *store.LLMBatch) map[string]any {
	if b == nil {
		return nil
	}
	jobs := b.Jobs
	if jobs == nil {
		jobs = map[string]string{}
	}
	out := map[string]any{
		"batch_id":         b.BatchID,
		"total":            b.Total,
		"queued":           b.Queued,
		"running":          b.Running,
		"completed":        b.Completed,
		"failed":           b.Failed,
		"cancelled":        b.Cancelled,
		"skipped":          b.Skipped,
		"done":             b.Queued == 0 && b.Running == 0,
		"status":           llmBatchSummaryStatus(b),
		"jobs":             jobs,
		"cancel_requested": b.CancelRequested,
		"job_type":         b.JobType,
		"created_by":       b.CreatedBy,
		"created_at":       b.CreatedAt,
		"updated_at":       b.UpdatedAt,
		"cancelled_at":     b.CancelledAt,
		"expires_at":       b.ExpiresAt,
	}
	if len(b.Errors) > 0 {
		out["errors"] = b.Errors
	}
	return out
}

// POST /api/llm/analyze/batch - admin/operator-initiated batch analysis of
// selected findings. Accepts an explicit finding_ids list OR a filter; resolves
// the set, dedupes against existing fresh verdicts (unless force), persists a
// durable batch + per-finding items, and wakes workers with bounded concurrency.
// The agent never calls this - analysis is always operator/admin initiated (LLM-022).
func (a *API) llmAnalyzeBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if a.rejectDisabledFeature(w, r, "llm_analysis") {
		return
	}
	if !a.requireLLMProcessingConsent(w, r) {
		return
	}
	if !a.requireLLMDataResidency(w, r) {
		return
	}
	tenant := TenantFromContext(r.Context())
	svc := a.llmServiceForTenant(r.Context(), tenant)
	if !svc.IsEnabled() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "LLM capability is disabled. Configure the server JANUS_LLM_* settings or a tenant LLM configuration.",
		})
		return
	}
	var req batchAnalyzeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	jobType := req.JobType
	if jobType == "" {
		jobType = llm.JobTypeFalsePositiveTriage
	}
	username, _ := r.Context().Value(UserContextKey).(string)
	if username == "" {
		username = "admin"
	}

	// Resolve the candidate finding set from the full findings list (in-memory
	// filter keeps the store interface small; capped read).
	all, err := a.store.Findings(r.Context(), 5000, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	selected := selectFindings(all, req)
	if len(selected) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no findings matched the selection"})
		return
	}
	if len(selected) > maxBatchFindings {
		selected = selected[:maxBatchFindings]
	}

	skipped := 0
	jobs := map[string]string{}
	items := make([]store.LLMBatchItem, 0, len(selected))
	for _, f := range selected {
		// Dedup: skip findings that already have a verdict unless force.
		if !req.Force {
			if v, err := a.store.GetVerdictByFinding(r.Context(), f.FindingID); err == nil && v != nil && v.Verdict != "" {
				skipped++
				continue
			}
		}
		jobID, err := svc.SubmitAnalysisJob(r.Context(), f.FindingID, jobType, username)
		if err != nil {
			items = append(items, store.LLMBatchItem{
				FindingID: f.FindingID, Status: "failed", Error: "create analysis job: " + err.Error(),
			})
			continue
		}
		jobs[f.FindingID] = jobID
		items = append(items, store.LLMBatchItem{
			FindingID: f.FindingID, JobID: jobID, Status: "queued",
		})
	}
	ttl := a.cfg.LLMBatchTTL
	if ttl <= 0 {
		ttl = defaultLLMBatchTTL
	}
	expires := time.Now().Add(ttl)
	batch := &store.LLMBatch{
		BatchID:   uuid.NewString(),
		TenantID:  tenant,
		CreatedBy: username,
		JobType:   jobType,
		Skipped:   skipped,
		ExpiresAt: &expires,
		Jobs:      jobs,
	}
	if err := a.store.CreateLLMBatch(r.Context(), batch, items); err != nil {
		writeError(w, err)
		return
	}
	batch.Total = len(items)
	for _, it := range items {
		switch it.Status {
		case "", "queued":
			batch.Queued++
		case "failed":
			batch.Failed++
		}
	}
	batch.Status = llmBatchSummaryStatus(batch)

	a.insertAudit(r, &store.AuditLog{
		Username: username,
		Action:   "LLM_ANALYZE_BATCH",
		Details:  "batch_id=" + batch.BatchID + " jobs=" + intStr(int64(len(jobs))) + " skipped=" + intStr(int64(skipped)),
	})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"batch_id": batch.BatchID,
		"total":    batch.Total,
		"skipped":  batch.Skipped,
		"jobs":     jobs,
		"status":   batch.Status,
		"message":  "batch queued; poll GET /api/llm/batches/" + batch.BatchID,
	})
}

// llmBatchStatus handles:
//
//	GET  /api/llm/batches             list caller-tenant batches
//	GET  /api/llm/batches/{id}        batch progress summary
//	POST /api/llm/batches/{id}/cancel cancel queued/running items (operator/admin)
//	POST /api/llm/batches/{id}/retry  requeue failed items (operator/admin)
func (a *API) llmBatchStatus(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/llm/batches")
	rest = strings.TrimPrefix(rest, "/")
	if rest == "" {
		a.listLLMBatches(w, r)
		return
	}
	if strings.HasSuffix(rest, "/cancel") {
		a.llmBatchAction(w, r, strings.TrimSuffix(rest, "/cancel"), "cancel")
		return
	}
	if strings.HasSuffix(rest, "/retry") {
		a.llmBatchAction(w, r, strings.TrimSuffix(rest, "/retry"), "retry")
		return
	}
	if strings.Contains(rest, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown batch route"})
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	batch, err := a.store.GetLLMBatch(r.Context(), TenantFromContext(r.Context()), rest)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown batch_id"})
			return
		}
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, llmBatchResponse(batch))
}

func (a *API) listLLMBatches(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 200"})
			return
		}
		limit = n
	}
	batches, err := a.store.ListLLMBatches(r.Context(), TenantFromContext(r.Context()), limit)
	if err != nil {
		writeError(w, err)
		return
	}
	if batches == nil {
		batches = []store.LLMBatch{}
	}
	w.Header().Set("X-Total-Count", intStr(int64(len(batches))))
	writeJSON(w, http.StatusOK, batches)
}

func (a *API) llmBatchAction(w http.ResponseWriter, r *http.Request, batchID, action string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if role, _ := r.Context().Value(RoleContextKey).(string); role != "operator" && role != "admin" {
		http.Error(w, "forbidden: operator or admin role required", http.StatusForbidden)
		return
	}
	if batchID == "" || strings.Contains(batchID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown batch_id"})
		return
	}
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	current, err := a.store.GetLLMBatch(ctx, tenant, batchID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown batch_id"})
			return
		}
		writeError(w, err)
		return
	}
	switch action {
	case "cancel":
		switch llmBatchSummaryStatus(current) {
		case "completed", "failed", "partial", "cancelled":
			writeJSON(w, http.StatusConflict, map[string]string{"error": "batch is already finished"})
			return
		}
		updated, err := a.store.CancelLLMBatch(ctx, tenant, batchID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown batch_id"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "LLM_BATCH_CANCEL",
			Details:  "batch_id=" + batchID,
		})
		writeJSON(w, http.StatusOK, llmBatchResponse(updated))
	case "retry":
		if current.CancelRequested {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot retry a cancelled batch"})
			return
		}
		if current.Failed == 0 {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "batch has no failed items to retry"})
			return
		}
		updated, err := a.store.RetryFailedLLMBatchItems(ctx, tenant, batchID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown batch_id"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "LLM_BATCH_RETRY",
			Details:  "batch_id=" + batchID + " failed=" + intStr(int64(current.Failed)),
		})
		writeJSON(w, http.StatusOK, llmBatchResponse(updated))
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown batch action"})
	}
}

// markLLMAnalysisJobFailed best-effort mirrors a durable batch item failure onto
// the persisted LLM job row so GET /api/llm/jobs reports the same state.
func (a *API) markLLMAnalysisJobFailed(ctx context.Context, jobID, msg string) {
	if jobID == "" {
		return
	}
	job, err := a.store.GetAnalysisJob(ctx, jobID)
	if err != nil || job == nil {
		return
	}
	now := time.Now()
	job.Status = llm.JobStatusFailed
	job.ErrorMsg = msg
	job.CompletedAt = &now
	_ = a.store.UpdateAnalysisJob(ctx, job)
}

// ProcessNextLLMBatchItem claims and processes one durable batch item. Returns
// handled=false when no queued work is claimable.
func (a *API) ProcessNextLLMBatchItem(ctx context.Context) (bool, error) {
	item, err := a.store.ClaimNextLLMBatchItem(ctx)
	if err != nil {
		return false, err
	}
	if item == nil {
		return false, nil
	}
	requeue := func() {
		relCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = a.store.CompleteLLMBatchItem(relCtx, item.BatchID, item.FindingID, "queued", "")
	}
	fail := func(msg string) error {
		if len(msg) > 500 {
			msg = msg[:500]
		}
		a.markLLMAnalysisJobFailed(ctx, item.JobID, msg)
		return a.store.CompleteLLMBatchItem(ctx, item.BatchID, item.FindingID, "failed", msg)
	}
	if ctx.Err() != nil {
		requeue()
		return true, nil
	}
	tenant := item.TenantID
	if tenant == "" {
		tenant = "default"
	}
	svc := a.llmServiceForTenant(ctx, tenant)
	if !svc.IsEnabled() {
		return true, fail("LLM capability is disabled")
	}
	if dataRegion, providerRegion, violated := a.llmDataResidencyViolation(ctx, tenant); violated {
		return true, fail(fmt.Sprintf("data residency mismatch: tenant region %s, provider region %s", dataRegion, providerRegion))
	}
	ictx := context.WithValue(ctx, TenantContextKey, tenant)
	finding, ok := a.findFindingByID(ictx, item.FindingID)
	if !ok {
		return true, fail("finding not found")
	}
	evidence := buildFindingEvidence(finding)
	var callErr error
	if item.JobType == llm.JobTypeRemediationSuggestion {
		_, callErr = svc.GenerateRemediation(ctx, item.JobID, evidence)
	} else {
		_, callErr = svc.AnalyzeFinding(ctx, item.JobID, evidence, "false-positive-triage")
	}
	if callErr != nil {
		if ctx.Err() != nil {
			requeue()
			return true, nil
		}
		return true, fail(callErr.Error())
	}
	if err := a.store.CompleteLLMBatchItem(ctx, item.BatchID, item.FindingID, "completed", ""); err != nil {
		return true, err
	}
	return true, nil
}

// drainLLMBatchQueue runs up to LLM.MaxConcurrent claim/process loops until no
// queued item remains. A non-blocking guard keeps concurrent kicks from
// multiplying worker pools.
func (a *API) drainLLMBatchQueue(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !a.llmBatchDraining.CompareAndSwap(false, true) {
		return
	}
	defer a.llmBatchDraining.Store(false)
	workers := a.cfg.LLM.MaxConcurrent
	if workers <= 0 {
		workers = 4
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				handled, err := a.ProcessNextLLMBatchItem(ctx)
				if err != nil {
					if ctx.Err() == nil {
						slog.Warn("llm batch worker error", "error", err)
					}
					return
				}
				if !handled {
					return
				}
			}
		}()
	}
	wg.Wait()
}

// RunLLMBatchWorker recovers/processes durable batch items across restarts and
// replicas until ctx is done, pruning expired batch metadata each tick.
func RunLLMBatchWorker(ctx context.Context, api *API, interval time.Duration) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	api.drainLLMBatchQueue(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			api.drainLLMBatchQueue(ctx)
			if err := api.store.PruneExpiredLLMBatches(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("prune expired LLM batches failed", "error", err)
			}
		}
	}
}

// selectFindings resolves the batch target set from an explicit id list or a filter.
func selectFindings(all []store.Finding, req batchAnalyzeRequest) []store.Finding {
	if len(req.FindingIDs) > 0 {
		want := make(map[string]bool, len(req.FindingIDs))
		for _, id := range req.FindingIDs {
			want[id] = true
		}
		var out []store.Finding
		for _, f := range all {
			if want[f.FindingID] {
				out = append(out, f)
			}
		}
		return out
	}
	if req.Filter == nil {
		return nil
	}
	f := req.Filter
	sevGte := f.SeverityGte
	statusFilter := f.Status
	switch f.Scope {
	case "all_critical":
		sevGte = 5
	case "all":
		// no severity floor; default to open findings unless an explicit status given
		if statusFilter == "" {
			statusFilter = "open"
		}
	}
	algo := strings.ToLower(strings.TrimSpace(f.Algorithm))
	var out []store.Finding
	for _, fn := range all {
		if sevGte > 0 && fn.Severity < sevGte {
			continue
		}
		if statusFilter != "" && fn.Status != statusFilter {
			continue
		}
		if f.HostUUID != "" && fn.HostUUID != f.HostUUID {
			continue
		}
		if algo != "" && !strings.Contains(strings.ToLower(fn.Algorithm), algo) {
			continue
		}
		out = append(out, fn)
	}
	return out
}

// buildFindingEvidence assembles a privacy-safe evidence object SERVER-SIDE from a
// stored finding's metadata. Control flow never trusts client- or agent-supplied
// evidence for the batch path (LLM-022 acceptance criterion).
func buildFindingEvidence(f store.Finding) []byte {
	ev := map[string]any{
		"finding_id":           f.FindingID,
		"algorithm":            f.Algorithm,
		"title":                f.Title,
		"description":          f.Description,
		"asset_ref":            f.AssetRef,
		"severity":             f.Severity,
		"detection_confidence": f.Confidence,
		"status":               f.Status,
		"policy_rule_id":       f.PolicyRuleID,
		"sensitivity":          "metadata-only",
	}
	b, _ := json.Marshal(ev)
	return b
}
