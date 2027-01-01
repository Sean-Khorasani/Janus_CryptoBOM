package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/llm"
	"github.com/janus-cbom/janus/server/internal/store"
)

type tenantAuthzMock struct {
	handlerMockStore
	assignments    []store.FindingAssignment
	certTenantSeen string
	jobs           map[string]*store.LLMAnalysisJob
	suggestions    map[string]*store.LLMSuggestion
	verdicts       map[string]*store.LLMVerdict
	setReviewCalls int
}

func (m *tenantAuthzMock) Findings(_ context.Context, _ int, tenant string) ([]store.Finding, error) {
	if tenant == "acme" {
		return []store.Finding{{FindingID: "f-acme", HostUUID: "h-acme", Status: "open", Severity: 5}}, nil
	}
	if tenant == "beta" {
		return []store.Finding{{FindingID: "f-beta", HostUUID: "h-beta", Status: "open", Severity: 5}}, nil
	}
	return nil, nil
}

func (m *tenantAuthzMock) Overview(_ context.Context, tenant string) (*store.Overview, error) {
	assets := int64(1)
	if tenant != "acme" {
		assets = 2
	}
	return &store.Overview{Assets: assets, ReadinessScore: 50}, nil
}

func (m *tenantAuthzMock) Migrations(_ context.Context, _ string) ([]store.Migration, error) {
	return nil, nil
}

func (m *tenantAuthzMock) ListFindingAssignments(_ context.Context) ([]store.FindingAssignment, error) {
	return m.assignments, nil
}

func (m *tenantAuthzMock) GetCertHealthForTenant(_ context.Context, tenant string) (*store.CertHealth, error) {
	m.certTenantSeen = tenant
	return &store.CertHealth{}, nil
}

func (m *tenantAuthzMock) FindingTenant(_ context.Context, findingID string) (string, error) {
	switch findingID {
	case "f-acme":
		return "acme", nil
	case "f-beta":
		return "beta", nil
	default:
		return "", nil
	}
}

func (m *tenantAuthzMock) GetAnalysisJob(_ context.Context, jobID string) (*store.LLMAnalysisJob, error) {
	return m.jobs[jobID], nil
}

func (m *tenantAuthzMock) GetVerdictByFinding(_ context.Context, findingID string) (*store.LLMVerdict, error) {
	if findingID == "f-acme" {
		return &store.LLMVerdict{VerdictID: "v-acme", FindingID: "f-acme"}, nil
	}
	return nil, errNoRows{}
}

func (m *tenantAuthzMock) GetVerdictByID(_ context.Context, verdictID string) (*store.LLMVerdict, error) {
	if v, ok := m.verdicts[verdictID]; ok {
		return v, nil
	}
	return nil, errNoRows{}
}

func (m *tenantAuthzMock) SetVerdictReview(_ context.Context, _ string, _ string, _ string, _ string) (*store.LLMVerdict, error) {
	m.setReviewCalls++
	return &store.LLMVerdict{}, nil
}

func (m *tenantAuthzMock) ListProvenance(_ context.Context, _ string) ([]store.LLMProvenance, error) {
	return nil, nil
}

func (m *tenantAuthzMock) GetSuggestionByFinding(_ context.Context, _ string) (*store.LLMSuggestion, error) {
	return &store.LLMSuggestion{SuggestionID: "s-acme", FindingID: "f-acme"}, nil
}

func (m *tenantAuthzMock) GetSuggestionByID(_ context.Context, id string) (*store.LLMSuggestion, error) {
	if s, ok := m.suggestions[id]; ok {
		return s, nil
	}
	return nil, store.ErrSuggestionNotFound
}

func (m *tenantAuthzMock) SetSuggestionReview(_ context.Context, _ string, _ string, _ string, _ string) (*store.LLMSuggestion, error) {
	m.setReviewCalls++
	return &store.LLMSuggestion{}, nil
}

func (m *tenantAuthzMock) ListAnalysisJobs(_ context.Context, _ store.QueryParams) ([]store.LLMAnalysisJob, int64, error) {
	return nil, 0, nil
}

type errNoRows struct{}

func (errNoRows) Error() string { return "no rows" }

func TestSLAMetricsDoesNotLeakCrossTenantAssignmentsOrCertHealth(t *testing.T) {
	due := time.Now().Add(-time.Hour)
	m := &tenantAuthzMock{
		assignments: []store.FindingAssignment{
			{FindingID: "f-acme", AssignedTo: "alice", DueDate: &due},
			{FindingID: "f-beta", AssignedTo: "bob", DueDate: &due},
		},
	}
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	rr := httptest.NewRecorder()
	api.slaMetrics(rr, httptest.NewRequest(http.MethodGet, "/api/sla/metrics", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if !strings.Contains(body, "f-acme") || strings.Contains(body, "f-beta") {
		t.Fatalf("SLA leaked cross-tenant assignment: %s", body)
	}
	if !strings.Contains(body, `"assigned_total":1`) || !strings.Contains(body, `"breached":1`) {
		t.Fatalf("SLA counts not tenant-scoped: %s", body)
	}
	if m.certTenantSeen != "acme" {
		t.Fatalf("cert health queried for tenant %q", m.certTenantSeen)
	}
}

func TestLLMChildRoutesEnforceFindingTenantOwnership(t *testing.T) {
	m := &tenantAuthzMock{
		jobs:        map[string]*store.LLMAnalysisJob{"j-beta": {JobID: "j-beta", FindingID: "f-beta", JobType: llm.JobTypeFalsePositiveTriage, Status: llm.JobStatusCompleted}},
		suggestions: map[string]*store.LLMSuggestion{"s-beta": {SuggestionID: "s-beta", FindingID: "f-beta"}},
		verdicts:    map[string]*store.LLMVerdict{"v-beta": {VerdictID: "v-beta", FindingID: "f-beta"}},
	}
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	acmeOp := complianceCtx("operator", "alice", "acme")
	acmeAdmin := complianceCtx("admin", "carol", "acme")

	cases := []struct {
		name string
		req  *http.Request
		call func(w http.ResponseWriter, r *http.Request)
	}{
		{"job detail", httptest.NewRequest(http.MethodGet, "/api/llm/jobs/j-beta", nil).WithContext(acmeOp), nil},
		{"verdict get", httptest.NewRequest(http.MethodGet, "/api/llm/verdicts/f-beta", nil).WithContext(acmeOp), nil},
		{"provenance", httptest.NewRequest(http.MethodGet, "/api/llm/provenance/f-beta", nil).WithContext(acmeOp), nil},
		{"suggestion get", httptest.NewRequest(http.MethodGet, "/api/llm/suggestions/f-beta", nil).WithContext(acmeOp), nil},
		{"suggestion review", httptest.NewRequest(http.MethodPost, "/api/llm/suggestions/s-beta/review", strings.NewReader(`{"decision":"approved"}`)).WithContext(acmeOp), nil},
		{"verdict review", httptest.NewRequest(http.MethodPost, "/api/llm/verdicts/v-beta/review", strings.NewReader(`{"decision":"approved"}`)).WithContext(acmeAdmin), nil},
	}
	for _, tc := range cases {
		rr := httptest.NewRecorder()
		switch tc.name {
		case "job detail":
			api.llmJobs(rr, tc.req)
		case "verdict get":
			api.llmVerdict(rr, tc.req)
		case "provenance":
			api.llmProvenance(rr, tc.req)
		case "suggestion get":
			api.llmSuggestion(rr, tc.req)
		case "suggestion review":
			api.reviewSuggestion(rr, tc.req, "s-beta")
		case "verdict review":
			api.reviewVerdict(rr, tc.req, "v-beta")
		}
		if rr.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404: %s", tc.name, rr.Code, rr.Body.String())
		}
	}
	if m.setReviewCalls != 0 {
		t.Fatalf("cross-tenant review mutated store %d time(s)", m.setReviewCalls)
	}
}

func TestLLMBatchStatusTenantIsolation(t *testing.T) {
	st := newBatchMockStore()
	st.batches["batch-tenant-test"] = &store.LLMBatch{BatchID: "batch-tenant-test", TenantID: "beta", CreatedBy: "bob"}
	st.items["batch-tenant-test"] = []store.LLMBatchItem{{BatchID: "batch-tenant-test", FindingID: "f1", JobID: "j1", Status: "queued"}}
	api := &API{store: st}
	rr := httptest.NewRecorder()
	api.llmBatchStatus(rr, httptest.NewRequest(http.MethodGet, "/api/llm/batches/batch-tenant-test", nil).WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant batch status = %d, want 404", rr.Code)
	}
	rr = httptest.NewRecorder()
	api.llmBatchStatus(rr, httptest.NewRequest(http.MethodGet, "/api/llm/batches/batch-tenant-test", nil).WithContext(complianceCtx("operator", "bob", "beta")))
	if rr.Code != http.StatusOK {
		t.Fatalf("own-tenant batch status = %d, want 200", rr.Code)
	}
}
