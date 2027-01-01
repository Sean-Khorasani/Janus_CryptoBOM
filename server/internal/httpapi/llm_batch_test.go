package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/llm"
	"github.com/janus-cbom/janus/server/internal/store"
)

type batchMockStore struct {
	handlerMockStore
	mu         sync.Mutex
	findings   []store.Finding
	verdicts   map[string]*store.LLMVerdict
	jobs       map[string]*store.LLMAnalysisJob
	batches    map[string]*store.LLMBatch
	items      map[string][]store.LLMBatchItem
	audits     []store.AuditLog
	provenance []store.LLMProvenance
	settings   *store.TenantSettings
}

func (m *batchMockStore) GetTenantSettings(_ context.Context, tenantID string) (*store.TenantSettings, error) {
	if m.settings != nil {
		c := *m.settings
		c.TenantID = tenantID
		return &c, nil
	}
	return store.DefaultTenantSettings(tenantID), nil
}

func newBatchMockStore() *batchMockStore {
	return &batchMockStore{
		verdicts: map[string]*store.LLMVerdict{},
		jobs:     map[string]*store.LLMAnalysisJob{},
		batches:  map[string]*store.LLMBatch{},
		items:    map[string][]store.LLMBatchItem{},
	}
}

func (m *batchMockStore) Findings(_ context.Context, _ int, _ string) ([]store.Finding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]store.Finding(nil), m.findings...), nil
}

func (m *batchMockStore) GetVerdictByFinding(_ context.Context, findingID string) (*store.LLMVerdict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.verdicts[findingID]; ok {
		c := *v
		return &c, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *batchMockStore) CreateAnalysisJob(_ context.Context, job *store.LLMAnalysisJob) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *job
	if c.Status == "" {
		c.Status = llm.JobStatusQueued
	}
	c.CreatedAt = time.Now()
	m.jobs[c.JobID] = &c
	return nil
}

func (m *batchMockStore) GetAnalysisJob(_ context.Context, jobID string) (*store.LLMAnalysisJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if j, ok := m.jobs[jobID]; ok {
		c := *j
		return &c, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *batchMockStore) UpdateAnalysisJob(_ context.Context, job *store.LLMAnalysisJob) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *job
	m.jobs[job.JobID] = &c
	return nil
}

func (m *batchMockStore) RecordProvenance(_ context.Context, prov *store.LLMProvenance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.provenance = append(m.provenance, *prov)
	return nil
}

func (m *batchMockStore) CreateVerdict(_ context.Context, v *store.LLMVerdict) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *v
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now()
	}
	m.verdicts[c.FindingID] = &c
	return nil
}

func (m *batchMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func (m *batchMockStore) batchViewLocked(b *store.LLMBatch) *store.LLMBatch {
	c := *b
	c.Total, c.Queued, c.Running, c.Completed, c.Failed, c.Cancelled = 0, 0, 0, 0, 0, 0
	c.Jobs = map[string]string{}
	errs := map[string]string{}
	for _, it := range m.items[b.BatchID] {
		c.Total++
		switch it.Status {
		case "queued":
			c.Queued++
		case "running":
			c.Running++
		case "completed":
			c.Completed++
		case "failed":
			c.Failed++
		case "cancelled":
			c.Cancelled++
		}
		if it.JobID != "" {
			c.Jobs[it.FindingID] = it.JobID
		}
		if it.Error != "" {
			errs[it.FindingID] = it.Error
		}
	}
	if len(errs) > 0 {
		c.Errors = errs
	}
	return &c
}

func (m *batchMockStore) CreateLLMBatch(_ context.Context, batch *store.LLMBatch, items []store.LLMBatchItem) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *batch
	now := time.Now()
	c.CreatedAt, c.UpdatedAt = now, now
	m.batches[c.BatchID] = &c
	copied := make([]store.LLMBatchItem, len(items))
	for i, it := range items {
		it.BatchID = c.BatchID
		if it.Status == "" {
			it.Status = "queued"
		}
		copied[i] = it
	}
	m.items[c.BatchID] = copied
	return nil
}

func (m *batchMockStore) GetLLMBatch(_ context.Context, tenantID, batchID string) (*store.LLMBatch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.batches[batchID]
	if !ok || b.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	return m.batchViewLocked(b), nil
}

func (m *batchMockStore) ListLLMBatches(_ context.Context, tenantID string, limit int) ([]store.LLMBatch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.LLMBatch
	for _, b := range m.batches {
		if b.TenantID == tenantID {
			out = append(out, *m.batchViewLocked(b))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *batchMockStore) CancelLLMBatch(_ context.Context, tenantID, batchID string) (*store.LLMBatch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.batches[batchID]
	if !ok || b.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	now := time.Now()
	b.CancelRequested = true
	b.CancelledAt = &now
	b.UpdatedAt = now
	items := m.items[batchID]
	for i := range items {
		if items[i].Status == "queued" || items[i].Status == "running" {
			items[i].Status = "cancelled"
			items[i].Error = "cancelled"
		}
	}
	m.items[batchID] = items
	return m.batchViewLocked(b), nil
}

func (m *batchMockStore) RetryFailedLLMBatchItems(_ context.Context, tenantID, batchID string) (*store.LLMBatch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.batches[batchID]
	if !ok || b.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	items := m.items[batchID]
	for i := range items {
		if items[i].Status == "failed" {
			items[i].Status = "queued"
			items[i].Error = ""
		}
	}
	m.items[batchID] = items
	b.UpdatedAt = time.Now()
	return m.batchViewLocked(b), nil
}

func (m *batchMockStore) ClaimNextLLMBatchItem(_ context.Context) (*store.LLMBatchItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for _, b := range m.batches {
		if b.CancelRequested || (b.ExpiresAt != nil && b.ExpiresAt.Before(now)) {
			continue
		}
		items := m.items[b.BatchID]
		for i := range items {
			if items[i].Status == "queued" {
				items[i].Status = "running"
				items[i].Attempts++
				m.items[b.BatchID] = items
				out := items[i]
				out.TenantID = b.TenantID
				out.JobType = b.JobType
				return &out, nil
			}
		}
	}
	return nil, nil
}

func (m *batchMockStore) CompleteLLMBatchItem(_ context.Context, batchID, findingID, status, errMsg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	items := m.items[batchID]
	for i := range items {
		if items[i].FindingID == findingID {
			items[i].Status = status
			items[i].Error = errMsg
		}
	}
	m.items[batchID] = items
	if b, ok := m.batches[batchID]; ok {
		b.UpdatedAt = time.Now()
	}
	return nil
}

func (m *batchMockStore) PruneExpiredLLMBatches(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, b := range m.batches {
		if b.ExpiresAt != nil && b.ExpiresAt.Before(now) {
			delete(m.batches, id)
			delete(m.items, id)
		}
	}
	return nil
}

func batchTestConfig(baseURL string, mode string) config.Config {
	return config.Config{
		LLM: config.LLMConfig{
			BaseURL:        baseURL,
			APIKeyEnv:      "JANUS_TEST_LLM_KEY",
			ModelAnalysis:  "gpt-4o-mini",
			TimeoutSeconds: 5,
			CapabilityMode: mode,
			MaxConcurrent:  2,
		},
		LLMBatchTTL: 48 * time.Hour,
	}
}

func sampleFindings() []store.Finding {
	return []store.Finding{
		{FindingID: "f1", Severity: 5, Status: "open", Algorithm: "RSA", HostUUID: "h1"},
		{FindingID: "f2", Severity: 4, Status: "open", Algorithm: "ECDSA", HostUUID: "h1"},
		{FindingID: "f3", Severity: 5, Status: "remediated", Algorithm: "RSA", HostUUID: "h2"},
		{FindingID: "f4", Severity: 2, Status: "open", Algorithm: "SHA-1", HostUUID: "h2"},
	}
}

func ids(fs []store.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.FindingID
	}
	return out
}

func TestSelectFindingsExplicitIDs(t *testing.T) {
	got := selectFindings(sampleFindings(), batchAnalyzeRequest{FindingIDs: []string{"f2", "f4"}})
	if len(got) != 2 || got[0].FindingID != "f2" || got[1].FindingID != "f4" {
		t.Fatalf("explicit ids: got %v", ids(got))
	}
}

func TestSelectFindingsScopeAllCritical(t *testing.T) {
	req := batchAnalyzeRequest{}
	req.Filter = &struct {
		SeverityGte int32  `json:"severity_gte"`
		Status      string `json:"status"`
		Algorithm   string `json:"algorithm"`
		HostUUID    string `json:"host_uuid"`
		Scope       string `json:"scope"`
	}{Scope: "all_critical"}
	got := selectFindings(sampleFindings(), req)
	// severity>=5: f1 and f3
	if len(got) != 2 {
		t.Fatalf("all_critical: expected 2, got %v", ids(got))
	}
}

func TestSelectFindingsFilterAlgorithmAndStatus(t *testing.T) {
	req := batchAnalyzeRequest{}
	req.Filter = &struct {
		SeverityGte int32  `json:"severity_gte"`
		Status      string `json:"status"`
		Algorithm   string `json:"algorithm"`
		HostUUID    string `json:"host_uuid"`
		Scope       string `json:"scope"`
	}{Algorithm: "rsa", Status: "open"}
	got := selectFindings(sampleFindings(), req)
	// rsa+open: expected f1
	if len(got) != 1 || got[0].FindingID != "f1" {
		t.Fatalf("rsa+open: expected [f1], got %v", ids(got))
	}
}

func TestSelectFindingsScopeAllDefaultsToOpen(t *testing.T) {
	req := batchAnalyzeRequest{}
	req.Filter = &struct {
		SeverityGte int32  `json:"severity_gte"`
		Status      string `json:"status"`
		Algorithm   string `json:"algorithm"`
		HostUUID    string `json:"host_uuid"`
		Scope       string `json:"scope"`
	}{Scope: "all"}
	got := selectFindings(sampleFindings(), req)
	// open findings only: f1, f2, f4 (f3 is remediated)
	if len(got) != 3 {
		t.Fatalf("all->open: expected 3, got %v", ids(got))
	}
}

func TestBuildFindingEvidenceIsMetadataOnly(t *testing.T) {
	ev := buildFindingEvidence(store.Finding{FindingID: "f1", Algorithm: "RSA", Severity: 5, Status: "open"})
	var m map[string]any
	if err := json.Unmarshal(ev, &m); err != nil {
		t.Fatalf("evidence not valid JSON: %v", err)
	}
	if m["finding_id"] != "f1" || m["algorithm"] != "RSA" {
		t.Fatalf("evidence missing fields: %v", m)
	}
	if m["sensitivity"] != "metadata-only" {
		t.Fatalf("evidence must be labelled metadata-only, got %v", m["sensitivity"])
	}
}

func TestLLMBatchCreatePersistsDurableQueueAndAudit(t *testing.T) {
	t.Setenv("JANUS_TEST_LLM_KEY", "test-key")
	st := newBatchMockStore()
	st.findings = []store.Finding{
		{FindingID: "f1", Severity: 5, Status: "open", Algorithm: "RSA"},
		{FindingID: "f2", Severity: 4, Status: "open", Algorithm: "ECDSA"},
	}
	st.verdicts["f2"] = &store.LLMVerdict{FindingID: "f2", Verdict: llm.VerdictConfirmed}
	api := &API{store: st, cfg: batchTestConfig("http://127.0.0.1:1", "analysis_only")}

	req := httptest.NewRequest(http.MethodPost, "/api/llm/analyze/batch",
		strings.NewReader(`{"finding_ids":["f1","f2"]}`)).WithContext(complianceCtx("operator", "alice", "acme"))
	rec := httptest.NewRecorder()
	api.llmAnalyzeBatch(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("create batch: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		BatchID string            `json:"batch_id"`
		Total   int               `json:"total"`
		Skipped int               `json:"skipped"`
		Status  string            `json:"status"`
		Jobs    map[string]string `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.BatchID == "" || resp.Total != 1 || resp.Skipped != 1 || resp.Status != "queued" {
		t.Fatalf("response = %+v", resp)
	}
	if resp.Jobs["f1"] == "" || resp.Jobs["f2"] != "" {
		t.Fatalf("jobs = %v, want only f1", resp.Jobs)
	}
	st.mu.Lock()
	batch := st.batches[resp.BatchID]
	items := append([]store.LLMBatchItem(nil), st.items[resp.BatchID]...)
	st.mu.Unlock()
	if batch == nil || batch.TenantID != "acme" || batch.CreatedBy != "alice" ||
		batch.JobType != llm.JobTypeFalsePositiveTriage || batch.Skipped != 1 {
		t.Fatalf("stored batch = %+v", batch)
	}
	if batch.ExpiresAt == nil || time.Until(*batch.ExpiresAt) < 47*time.Hour {
		t.Fatalf("batch expires_at = %v, want ~48h", batch.ExpiresAt)
	}
	if len(items) != 1 || items[0].FindingID != "f1" || items[0].Status != "queued" ||
		items[0].JobID != resp.Jobs["f1"] {
		t.Fatalf("items = %+v", items)
	}
	foundAudit := false
	for _, al := range st.audits {
		if al.Action == "LLM_ANALYZE_BATCH" && al.TenantID == "acme" && al.Username == "alice" &&
			strings.Contains(al.Details, "batch_id="+resp.BatchID) &&
			strings.Contains(al.Details, "skipped=1") {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("missing LLM_ANALYZE_BATCH audit: %+v", st.audits)
	}

	// Missing/unknown selection is rejected before persisting a batch.
	st.findings = nil
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/llm/analyze/batch",
		strings.NewReader(`{"finding_ids":["missing"]}`)).WithContext(complianceCtx("operator", "alice", "acme"))
	api.llmAnalyzeBatch(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty selection: got %d, want 400", rec.Code)
	}
}

func TestLLMBatchStatusListCancelRetry(t *testing.T) {
	st := newBatchMockStore()
	now := time.Now()
	exp := now.Add(time.Hour)
	if err := st.CreateLLMBatch(context.Background(), &store.LLMBatch{
		BatchID: "b-mixed", TenantID: "acme", CreatedBy: "alice", JobType: "false_positive_triage", ExpiresAt: &exp,
	}, []store.LLMBatchItem{
		{BatchID: "b-mixed", FindingID: "f1", JobID: "j1", Status: "completed"},
		{BatchID: "b-mixed", FindingID: "f2", JobID: "j2", Status: "failed", Error: "provider 500"},
		{BatchID: "b-mixed", FindingID: "f3", JobID: "j3", Status: "queued"},
	}); err != nil {
		t.Fatal(err)
	}
	api := &API{store: st}
	acmeOp := complianceCtx("operator", "alice", "acme")
	acmeViewer := complianceCtx("viewer", "vic", "acme")
	betaOp := complianceCtx("operator", "bob", "beta")

	getBatch := func(ctx context.Context, id string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.llmBatchStatus(rec, httptest.NewRequest(http.MethodGet, "/api/llm/batches/"+id, nil).WithContext(ctx))
		return rec
	}
	rec := getBatch(acmeOp, "b-mixed")
	if rec.Code != http.StatusOK {
		t.Fatalf("own batch status: %d %s", rec.Code, rec.Body.String())
	}
	var status map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["status"] != "queued" || status["total"] != float64(3) || status["completed"] != float64(1) ||
		status["failed"] != float64(1) || status["queued"] != float64(1) || status["done"] != false {
		t.Fatalf("status payload = %v", status)
	}
	if errs, _ := status["errors"].(map[string]any); errs["f2"] != "provider 500" {
		t.Fatalf("status errors = %v", status["errors"])
	}
	if rec := getBatch(betaOp, "b-mixed"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant status: got %d, want 404", rec.Code)
	}

	// List is tenant-scoped and returns totals.
	rec = httptest.NewRecorder()
	api.llmBatchStatus(rec, httptest.NewRequest(http.MethodGet, "/api/llm/batches?limit=10", nil).WithContext(acmeOp))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("list acme: rc=%d total=%q body=%s", rec.Code, rec.Header().Get("X-Total-Count"), rec.Body.String())
	}
	var list []store.LLMBatch
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0].BatchID != "b-mixed" {
		t.Fatalf("list payload = %+v err=%v", list, err)
	}
	rec = httptest.NewRecorder()
	api.llmBatchStatus(rec, httptest.NewRequest(http.MethodGet, "/api/llm/batches", nil).WithContext(betaOp))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("list beta: rc=%d total=%q", rec.Code, rec.Header().Get("X-Total-Count"))
	}

	doAction := func(ctx context.Context, method, id, action string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.llmBatchStatus(rec, httptest.NewRequest(method, "/api/llm/batches/"+id+"/"+action, nil).WithContext(ctx))
		return rec
	}
	if rec := doAction(acmeViewer, http.MethodPost, "b-mixed", "cancel"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer cancel: got %d, want 403", rec.Code)
	}
	if rec := doAction(acmeOp, http.MethodGet, "b-mixed", "cancel"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET cancel: got %d, want 405", rec.Code)
	}
	if rec := doAction(betaOp, http.MethodPost, "b-mixed", "cancel"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant cancel: got %d, want 404", rec.Code)
	}
	rec = doAction(acmeOp, http.MethodPost, "b-mixed", "cancel")
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["status"] != "cancelled" || status["cancelled"] != float64(1) ||
		status["completed"] != float64(1) || status["failed"] != float64(1) || status["done"] != true {
		t.Fatalf("cancelled payload = %v", status)
	}
	if rec := doAction(acmeOp, http.MethodPost, "b-mixed", "cancel"); rec.Code != http.StatusConflict {
		t.Fatalf("repeat cancel: got %d, want 409", rec.Code)
	}
	if rec := doAction(acmeOp, http.MethodPost, "b-mixed", "retry"); rec.Code != http.StatusConflict {
		t.Fatalf("retry cancelled batch: got %d, want 409", rec.Code)
	}
	if rec := doAction(acmeOp, http.MethodPost, "missing", "cancel"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing cancel: got %d, want 404", rec.Code)
	}

	// Retry requeues failed items and audits the actor.
	if err := st.CreateLLMBatch(context.Background(), &store.LLMBatch{
		BatchID: "b-fail", TenantID: "acme", CreatedBy: "alice", JobType: "false_positive_triage",
	}, []store.LLMBatchItem{
		{BatchID: "b-fail", FindingID: "f9", JobID: "j9", Status: "failed", Error: "boom"},
	}); err != nil {
		t.Fatal(err)
	}
	rec = doAction(acmeOp, http.MethodPost, "b-fail", "retry")
	if rec.Code != http.StatusOK {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["status"] != "queued" || status["queued"] != float64(1) || status["failed"] != float64(0) {
		t.Fatalf("retried payload = %v", status)
	}
	if rec := doAction(acmeOp, http.MethodPost, "b-fail", "retry"); rec.Code != http.StatusConflict {
		t.Fatalf("retry with no failures: got %d, want 409", rec.Code)
	}
	actions := map[string]bool{}
	for _, al := range st.audits {
		if al.TenantID == "acme" && al.Username == "alice" {
			actions[al.Action] = true
		}
	}
	if !actions["LLM_BATCH_CANCEL"] || !actions["LLM_BATCH_RETRY"] {
		t.Fatalf("missing batch action audits: %+v", st.audits)
	}
}

func TestLLMBatchWorkerProcessesAndFailsItems(t *testing.T) {
	t.Setenv("JANUS_TEST_LLM_KEY", "test-key")
	failProvider := false
	providerCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls++
		if failProvider {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"upstream boom"}`))
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			t.Errorf("unexpected provider path %q", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "gpt-4o-mini",
			"choices": []map[string]any{{
				"message": map[string]string{
					"content": `{"verdict":"confirmed","adjusted_severity":null,"confidence":0.9,"reasoning":"weak cipher","evidence_citations":["ev-1"],"abstention_reason":null}`,
				},
			}},
			"usage": map[string]int{"prompt_tokens": 100, "completion_tokens": 25},
		})
	}))
	defer srv.Close()

	st := newBatchMockStore()
	st.findings = []store.Finding{
		{FindingID: "f1", Severity: 5, Status: "open", Algorithm: "RSA", HostUUID: "h1"},
		{FindingID: "f2", Severity: 4, Status: "open", Algorithm: "ECDSA", HostUUID: "h1"},
	}
	st.jobs["j1"] = &store.LLMAnalysisJob{JobID: "j1", FindingID: "f1", JobType: llm.JobTypeFalsePositiveTriage, Status: llm.JobStatusQueued}
	st.jobs["j2"] = &store.LLMAnalysisJob{JobID: "j2", FindingID: "f2", JobType: llm.JobTypeFalsePositiveTriage, Status: llm.JobStatusQueued}
	if err := st.CreateLLMBatch(context.Background(), &store.LLMBatch{
		BatchID: "b-work", TenantID: "acme", CreatedBy: "alice", JobType: llm.JobTypeFalsePositiveTriage,
	}, []store.LLMBatchItem{
		{BatchID: "b-work", FindingID: "f1", JobID: "j1", Status: "queued"},
		{BatchID: "b-work", FindingID: "f2", JobID: "j2", Status: "queued"},
	}); err != nil {
		t.Fatal(err)
	}
	api := &API{store: st, cfg: batchTestConfig(srv.URL, "analysis_only")}
	ctx := context.Background()

	handled, err := api.ProcessNextLLMBatchItem(ctx)
	if err != nil || !handled {
		t.Fatalf("process first item: handled=%v err=%v", handled, err)
	}
	if got := st.items["b-work"][0].Status; got != "completed" {
		t.Fatalf("first item status = %q, want completed (err=%q)", got, st.items["b-work"][0].Error)
	}
	if job := st.jobs["j1"]; job.Status != llm.JobStatusCompleted {
		t.Fatalf("job j1 status = %q, want completed", job.Status)
	}
	if v := st.verdicts["f1"]; v == nil || v.Verdict != llm.VerdictConfirmed {
		t.Fatalf("verdict for f1 = %+v", v)
	}
	if len(st.provenance) != 1 || st.provenance[0].JobID != "j1" {
		t.Fatalf("provenance = %+v", st.provenance)
	}

	// Provider failure marks the second item and analysis job failed.
	failProvider = true
	handled, err = api.ProcessNextLLMBatchItem(ctx)
	if err != nil || !handled {
		t.Fatalf("process second item: handled=%v err=%v", handled, err)
	}
	if got := st.items["b-work"][1].Status; got != "failed" || st.items["b-work"][1].Error == "" {
		t.Fatalf("second item = %+v, want failed with error", st.items["b-work"][1])
	}
	if job := st.jobs["j2"]; job.Status != llm.JobStatusFailed {
		t.Fatalf("job j2 status = %q, want failed", job.Status)
	}
	handled, err = api.ProcessNextLLMBatchItem(ctx)
	if err != nil || handled {
		t.Fatalf("empty queue: handled=%v err=%v", handled, err)
	}

	// Disabled LLM provider fails claimed items instead of leaving them running.
	st.jobs["j3"] = &store.LLMAnalysisJob{JobID: "j3", FindingID: "f1", JobType: llm.JobTypeFalsePositiveTriage, Status: llm.JobStatusQueued}
	if err := st.CreateLLMBatch(context.Background(), &store.LLMBatch{
		BatchID: "b-disabled", TenantID: "acme", CreatedBy: "alice", JobType: llm.JobTypeFalsePositiveTriage,
	}, []store.LLMBatchItem{{BatchID: "b-disabled", FindingID: "f1", JobID: "j3", Status: "queued"}}); err != nil {
		t.Fatal(err)
	}
	disabled := &API{store: st, cfg: config.Config{}}
	handled, err = disabled.ProcessNextLLMBatchItem(ctx)
	if err != nil || !handled {
		t.Fatalf("disabled process: handled=%v err=%v", handled, err)
	}
	var disabledItem store.LLMBatchItem
	for _, batches := range st.items {
		for _, it := range batches {
			if it.BatchID == "b-disabled" {
				disabledItem = it
			}
		}
	}
	if disabledItem.Status != "failed" || !strings.Contains(disabledItem.Error, "disabled") {
		t.Fatalf("disabled item = %+v", disabledItem)
	}

	// Queued work fails closed when tenant data residency no longer matches the
	// effective provider region, without calling the provider.
	st.settings = &store.TenantSettings{TenantID: "acme", DataRegion: "eu-central-1"}
	mismatchCfg := batchTestConfig(srv.URL, "analysis_only")
	mismatchCfg.LLM.ProviderRegion = "us-east-1"
	mismatch := &API{store: st, cfg: mismatchCfg}
	st.jobs["j4"] = &store.LLMAnalysisJob{JobID: "j4", FindingID: "f1", JobType: llm.JobTypeFalsePositiveTriage, Status: llm.JobStatusQueued}
	if err := st.CreateLLMBatch(context.Background(), &store.LLMBatch{
		BatchID: "b-residency", TenantID: "acme", CreatedBy: "alice", JobType: llm.JobTypeFalsePositiveTriage,
	}, []store.LLMBatchItem{{BatchID: "b-residency", FindingID: "f1", JobID: "j4", Status: "queued"}}); err != nil {
		t.Fatal(err)
	}
	callsBefore := providerCalls
	handled, err = mismatch.ProcessNextLLMBatchItem(ctx)
	if err != nil || !handled {
		t.Fatalf("residency process: handled=%v err=%v", handled, err)
	}
	var residencyItem store.LLMBatchItem
	for _, batches := range st.items {
		for _, it := range batches {
			if it.BatchID == "b-residency" {
				residencyItem = it
			}
		}
	}
	if residencyItem.Status != "failed" || !strings.Contains(residencyItem.Error, "data residency mismatch") ||
		!strings.Contains(residencyItem.Error, "eu-central-1") || !strings.Contains(residencyItem.Error, "us-east-1") {
		t.Fatalf("residency item = %+v", residencyItem)
	}
	if providerCalls != callsBefore {
		t.Fatalf("provider called %d times despite residency mismatch", providerCalls-callsBefore)
	}
}
