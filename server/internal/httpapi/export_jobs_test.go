package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type exportJobsMockStore struct {
	*handlerMockStore
	mu       sync.Mutex
	jobs     map[string]*store.ExportJob
	order    []string
	audits   []store.AuditLog
	nextID   int
	pruned   int
	claimErr error
}

func newExportJobsMockStore() *exportJobsMockStore {
	return &exportJobsMockStore{
		handlerMockStore: &handlerMockStore{
			hostTenants: map[string]string{},
			findings: []store.Finding{{
				FindingID: "finding-1", HostUUID: "host-a1", Severity: 4, Title: "Weak RSA",
				Description: "rsa-1024", AssetRef: "/app/key.pem", Algorithm: "RSA-1024",
				PolicyRuleID: "JANUS-CLASSICAL-001", MigrationProfile: "mlkem", Status: "open",
				CreatedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			}},
			components: []store.Component{{
				BomRef: "pkg:openssl@3.0", Name: "openssl", Version: "3.0",
				ComponentType: "library", FilePath: "/app/libssl.so",
			}},
		},
		jobs: map[string]*store.ExportJob{},
	}
}

func (m *exportJobsMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func cloneExportJob(j *store.ExportJob) *store.ExportJob {
	if j == nil {
		return nil
	}
	c := *j
	c.Body = append([]byte(nil), j.Body...)
	return &c
}

func (m *exportJobsMockStore) CreateExportJob(_ context.Context, tenantID, format, requestedBy string) (*store.ExportJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	id := "job-" + intStr(int64(m.nextID))
	j := &store.ExportJob{
		JobID: id, TenantID: tenantID, Format: format, RequestedBy: requestedBy,
		Status: "pending", CreatedAt: time.Now().UTC(),
	}
	m.jobs[id] = j
	m.order = append(m.order, id)
	return cloneExportJob(j), nil
}

func (m *exportJobsMockStore) GetExportJob(_ context.Context, tenantID, jobID string) (*store.ExportJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[jobID]
	if !ok || j.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	return cloneExportJob(j), nil
}

func (m *exportJobsMockStore) ListExportJobs(_ context.Context, tenantID string, limit int) ([]store.ExportJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.ExportJob{}
	for i := len(m.order) - 1; i >= 0; i-- {
		j := m.jobs[m.order[i]]
		if j.TenantID == tenantID {
			out = append(out, *cloneExportJob(j))
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *exportJobsMockStore) ClaimNextExportJob(_ context.Context) (*store.ExportJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.claimErr != nil {
		return nil, m.claimErr
	}
	ids := append([]string(nil), m.order...)
	sort.Strings(ids)
	for _, id := range ids {
		j := m.jobs[id]
		if j.Status == "pending" {
			now := time.Now().UTC()
			j.Status = "running"
			j.StartedAt = &now
			return cloneExportJob(j), nil
		}
	}
	return nil, nil
}

func (m *exportJobsMockStore) CompleteExportJob(_ context.Context, jobID string, body []byte, filename, contentType string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[jobID]
	if !ok || j.Status != "running" {
		return errors.New("job not running")
	}
	now := time.Now().UTC()
	exp := now.Add(7 * 24 * time.Hour)
	j.Status = "completed"
	j.Body = append([]byte(nil), body...)
	j.Size = len(body)
	j.Filename = filename
	j.ContentType = contentType
	j.CompletedAt = &now
	j.ExpiresAt = &exp
	return nil
}

func (m *exportJobsMockStore) FailExportJob(_ context.Context, jobID, errMsg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[jobID]
	if !ok {
		return errors.New("missing job")
	}
	now := time.Now().UTC()
	j.Status = "failed"
	j.Error = errMsg
	j.CompletedAt = &now
	return nil
}

func (m *exportJobsMockStore) PruneExpiredExportJobs(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruned++
	return nil
}

func exportJobRequest(method, path, body, user, role, tenant string) *http.Request {
	return iamCtxRequest(method, path, body, user, role, tenant)
}

func TestExportJobsCreateListIsolationAndDownload(t *testing.T) {
	st := newExportJobsMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	// Create as viewer (exports are tenant-readable).
	rec := httptest.NewRecorder()
	api.exports(rec, exportJobRequest(http.MethodPost, "/api/exports", `{"format":" CSV "}`, "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("create export job: %d %s", rec.Code, rec.Body.String())
	}
	var created store.ExportJob
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.JobID != "job-1" || created.TenantID != "tenant-a" || created.Format != "csv" ||
		created.RequestedBy != "viewer-a" || created.Status != "pending" {
		t.Fatalf("created job = %+v", created)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "EXPORT_JOB_CREATE" || st.audits[0].Username != "viewer-a" ||
		st.audits[0].TenantID != "tenant-a" || !strings.Contains(st.audits[0].Details, "job_id=job-1") ||
		!strings.Contains(st.audits[0].Details, "format=csv") {
		t.Fatalf("create audit = %+v", st.audits)
	}
	// Validation and method gates.
	for _, body := range []string{`not-json`, `{}`, `{"format":"docx"}`, `{"format":""}`} {
		rec = httptest.NewRecorder()
		api.exports(rec, exportJobRequest(http.MethodPost, "/api/exports", body, "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid create body %q: got %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	api.exports(rec, exportJobRequest(http.MethodDelete, "/api/exports", "", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE exports: got %d, want 405", rec.Code)
	}
	// Tenant-scoped list; other tenant sees none.
	rec = httptest.NewRecorder()
	api.exports(rec, exportJobRequest(http.MethodGet, "/api/exports", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("list jobs: %d total=%q (%s)", rec.Code, rec.Header().Get("X-Total-Count"), rec.Body.String())
	}
	var list []store.ExportJob
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].JobID != "job-1" || strings.Contains(rec.Body.String(), `"body"`) {
		t.Fatalf("list response = %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.exports(rec, exportJobRequest(http.MethodGet, "/api/exports", "", "viewer-b", "viewer", "tenant-b"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "0" || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("tenant-b list leaked job: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.exports(rec, exportJobRequest(http.MethodGet, "/api/exports?limit=0", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid list limit: got %d, want 400", rec.Code)
	}

	// Job status isolation, 404s, method gate.
	rec = httptest.NewRecorder()
	api.exportJobItem(rec, exportJobRequest(http.MethodGet, "/api/exports/job-1", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"job_id":"job-1"`) {
		t.Fatalf("get job: %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		method, path, tenant string
		want                 int
	}{
		{http.MethodGet, "/api/exports/job-1", "tenant-b", http.StatusNotFound},
		{http.MethodGet, "/api/exports/missing", "tenant-a", http.StatusNotFound},
		{http.MethodGet, "/api/exports/", "tenant-a", http.StatusNotFound},
		{http.MethodGet, "/api/exports/a/b", "tenant-a", http.StatusNotFound},
		{http.MethodPost, "/api/exports/job-1", "tenant-a", http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/exports/job-1/download", "tenant-b", http.StatusNotFound},
	} {
		rec = httptest.NewRecorder()
		api.exportJobItem(rec, exportJobRequest(tc.method, tc.path, "{}", "u", "viewer", tc.tenant))
		if rec.Code != tc.want {
			t.Fatalf("%s %s as %s: got %d, want %d (%s)", tc.method, tc.path, tc.tenant, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Pending download is 409.
	rec = httptest.NewRecorder()
	api.exportJobItem(rec, exportJobRequest(http.MethodGet, "/api/exports/job-1/download", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "pending") {
		t.Fatalf("pending download: %d %s", rec.Code, rec.Body.String())
	}

	// Complete the job and download it.
	st.mu.Lock()
	now := time.Now().UTC()
	st.jobs["job-1"].Status = "completed"
	st.jobs["job-1"].Body = []byte("finding_id\nfinding-1\n")
	st.jobs["job-1"].Size = len(st.jobs["job-1"].Body)
	st.jobs["job-1"].Filename = "janus-findings.csv"
	st.jobs["job-1"].ContentType = "text/csv"
	st.jobs["job-1"].CompletedAt = &now
	st.mu.Unlock()
	rec = httptest.NewRecorder()
	api.exportJobItem(rec, exportJobRequest(http.MethodGet, "/api/exports/job-1/download", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("download: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "finding_id\nfinding-1\n" ||
		rec.Header().Get("Content-Type") != "text/csv" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="janus-findings.csv"` ||
		rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("X-Export-Job-ID") != "job-1" {
		t.Fatalf("download headers/body = %v %q", rec.Header(), rec.Body.String())
	}
	st.mu.Lock()
	audits := append([]store.AuditLog(nil), st.audits...)
	st.mu.Unlock()
	foundDownload := false
	for _, al := range audits {
		if al.Action == "EXPORT_JOB_DOWNLOAD" && al.Username == "op-a" && al.TenantID == "tenant-a" {
			foundDownload = true
			if !strings.Contains(al.Details, "job_id=job-1") || !strings.Contains(al.Details, "filename=janus-findings.csv") {
				t.Fatalf("download audit details = %q", al.Details)
			}
		}
	}
	if !foundDownload {
		t.Fatalf("missing EXPORT_JOB_DOWNLOAD audit: %+v", audits)
	}
}

func TestExportJobWorkerProcessesFormatsAndFailures(t *testing.T) {
	st := newExportJobsMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	ctx := context.Background()

	formats := []string{"cyclonedx", "csv", "sarif", "siem", "ocsf", "cef"}
	for _, format := range formats {
		if _, err := st.CreateExportJob(ctx, "tenant-a", format, "op-a"); err != nil {
			t.Fatal(err)
		}
		handled, err := api.ProcessNextExportJob(ctx)
		if err != nil || !handled {
			t.Fatalf("process %s: handled=%v err=%v", format, handled, err)
		}
	}
	handled, err := api.ProcessNextExportJob(ctx)
	if err != nil || handled {
		t.Fatalf("empty queue: handled=%v err=%v", handled, err)
	}
	st.mu.Lock()
	jobs := append([]store.ExportJob(nil), func() []store.ExportJob {
		out := []store.ExportJob{}
		for _, id := range []string{"job-1", "job-2", "job-3", "job-4", "job-5", "job-6"} {
			out = append(out, *cloneExportJob(st.jobs[id]))
		}
		return out
	}()...)
	st.mu.Unlock()
	for i, j := range jobs {
		if j.Status != "completed" || len(j.Body) == 0 || j.Filename == "" || j.ContentType == "" ||
			j.Size != len(j.Body) || j.StartedAt == nil || j.CompletedAt == nil || j.ExpiresAt == nil {
			t.Fatalf("job %s (%s) = %+v", j.JobID, formats[i], j)
		}
	}
	csvBody := string(jobs[1].Body)
	if !strings.Contains(csvBody, "finding_id,host_uuid") || !strings.Contains(csvBody, "finding-1") ||
		!strings.Contains(csvBody, "RSA-1024") {
		t.Fatalf("csv body = %q", csvBody)
	}
	if jobs[1].ContentType != "text/csv" || jobs[1].Filename != "janus-findings.csv" {
		t.Fatalf("csv metadata = %+v", jobs[1])
	}
	if !strings.Contains(string(jobs[0].Body), `"bomFormat":"CycloneDX"`) ||
		!strings.Contains(string(jobs[0].Body), "pkg:openssl@3.0") {
		t.Fatalf("cyclonedx body = %s", jobs[0].Body)
	}
	if !strings.Contains(string(jobs[2].Body), `"version":"2.1.0"`) ||
		!strings.Contains(string(jobs[2].Body), "JANUS-CLASSICAL-001") {
		t.Fatalf("sarif body = %s", jobs[2].Body)
	}
	if !strings.Contains(string(jobs[3].Body), `"finding_id":"finding-1"`) ||
		jobs[3].ContentType != "application/x-json-stream" {
		t.Fatalf("siem metadata/body = %+v %s", jobs[3], jobs[3].Body)
	}
	if !strings.Contains(string(jobs[4].Body), `"class_uid":2004`) ||
		jobs[4].ContentType != "application/x-ndjson" || jobs[4].Filename != "janus-ocsf.jsonl" {
		t.Fatalf("ocsf metadata/body = %+v %s", jobs[4], jobs[4].Body)
	}
	if !strings.Contains(string(jobs[5].Body), "CEF:0|Janus|CryptoBOM|") ||
		jobs[5].ContentType != "text/plain; charset=utf-8" || jobs[5].Filename != "janus-findings.cef" {
		t.Fatalf("cef metadata/body = %+v %s", jobs[5], jobs[5].Body)
	}

	// Generation failure marks the job failed with the error message.
	failStore := &exportJobsFailStore{exportJobsMockStore: newExportJobsMockStore()}
	failAPI := &API{store: failStore, revoked: newRevocationCache()}
	job, err := failStore.CreateExportJob(ctx, "tenant-a", "cyclonedx", "op-a")
	if err != nil {
		t.Fatal(err)
	}
	handled, err = failAPI.ProcessNextExportJob(ctx)
	if err != nil || !handled {
		t.Fatalf("process failure job: handled=%v err=%v", handled, err)
	}
	failStore.mu.Lock()
	failed := *cloneExportJob(failStore.jobs[job.JobID])
	failStore.mu.Unlock()
	if failed.Status != "failed" || !strings.Contains(failed.Error, "HTTP 500") {
		t.Fatalf("failed job = %+v", failed)
	}
	// Claim error propagates.
	failStore.claimErr = errors.New("claim failed")
	if handled, err = failAPI.ProcessNextExportJob(ctx); handled || err == nil {
		t.Fatalf("claim error: handled=%v err=%v", handled, err)
	}
}

type exportJobsFailStore struct {
	*exportJobsMockStore
}

func (m *exportJobsFailStore) Components(_ context.Context, _ int, _ string) ([]store.Component, error) {
	return nil, errors.New("component store down")
}
