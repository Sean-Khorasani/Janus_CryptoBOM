package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type caseEvidenceMockStore struct {
	*socCaseMockStore
	evidence     map[string][]store.CaseEvidence
	nextEvidence int
}

func newCaseEvidenceMockStore() *caseEvidenceMockStore {
	return &caseEvidenceMockStore{
		socCaseMockStore: newSOCCaseMockStore(),
		evidence:         map[string][]store.CaseEvidence{},
	}
}

func (m *caseEvidenceMockStore) ListCaseEvidence(_ context.Context, tenantID, caseID string) ([]store.CaseEvidence, error) {
	out := []store.CaseEvidence{}
	for _, e := range m.evidence[tenantID] {
		if e.CaseID == caseID {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *caseEvidenceMockStore) CreateCaseEvidence(_ context.Context, e *store.CaseEvidence) (*store.CaseEvidence, error) {
	m.nextEvidence++
	saved := *e
	saved.EvidenceID = fmt.Sprintf("ev-%d", m.nextEvidence)
	saved.CreatedAt = time.Now().UTC()
	m.evidence[saved.TenantID] = append(m.evidence[saved.TenantID], saved)
	return &saved, nil
}

func (m *caseEvidenceMockStore) DeleteCaseEvidence(_ context.Context, tenantID, evidenceID string) (bool, error) {
	rows := m.evidence[tenantID]
	for i := range rows {
		if rows[i].EvidenceID == evidenceID {
			m.evidence[tenantID] = append(rows[:i], rows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func TestCaseEvidenceCRUDValidationRolesAndAudit(t *testing.T) {
	st := newCaseEvidenceMockStore()
	st.cases["tenant-a"] = []store.SOCCase{
		{CaseID: "case-a", TenantID: "tenant-a", Title: "Case A", Status: "new", FindingIDs: []string{}},
	}
	st.cases["tenant-b"] = []store.SOCCase{
		{CaseID: "case-b", TenantID: "tenant-b", Title: "Case B", Status: "new", FindingIDs: []string{}},
	}
	api := &API{store: st}

	// Empty list for viewer; unknown/cross-tenant case 404.
	w := httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-a/evidence", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || !strings.Contains(w.Body.String(), "[]") {
		t.Fatalf("empty evidence list = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-b/evidence", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant evidence list = %d", w.Code)
	}

	// Viewer cannot add; POST validation matrix.
	noteBody := `{"kind":"note","label":"Analyst note","content":"Observed legacy TLS on gateway"}`
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/evidence", noteBody, "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST evidence = %d", w.Code)
	}
	for _, bad := range []string{
		`not-json`,
		`{"kind":"bogus","content":"x"}`,
		`{"kind":"note","content":""}`,
		`{"kind":"note","content":"bad\u0001control"}`,
		fmt.Sprintf(`{"kind":"note","content":"%s"}`, strings.Repeat("n", 4001)),
		fmt.Sprintf(`{"kind":"note","label":"%s","content":"x"}`, strings.Repeat("l", 121)),
		`{"kind":"link","content":"javascript:alert(1)"}`,
		`{"kind":"link","content":"not-a-url"}`,
		fmt.Sprintf(`{"kind":"link","content":"https://example.com/%s"}`, strings.Repeat("a", 2030)),
	} {
		w = httptest.NewRecorder()
		api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/evidence", bad, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad evidence %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Add note and link.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/evidence", noteBody, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"evidence_id":"ev-1"`) || !strings.Contains(w.Body.String(), `"kind":"note"`) || !strings.Contains(w.Body.String(), `"case_id":"case-a"`) || !strings.Contains(w.Body.String(), `"created_by":"op-a"`) {
		t.Fatalf("add note = %d %s", w.Code, w.Body.String())
	}
	linkBody := `{"kind":"link","label":"Ticket","content":"https://tickets.example/INC-100"}`
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/evidence", linkBody, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"evidence_id":"ev-2"`) || !strings.Contains(w.Body.String(), `"kind":"link"`) {
		t.Fatalf("add link = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-a/evidence", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" || !strings.Contains(w.Body.String(), "Observed legacy TLS") || !strings.Contains(w.Body.String(), "tickets.example") {
		t.Fatalf("evidence list = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	// Delete roles, tenant isolation, success and idempotency.
	w = httptest.NewRecorder()
	api.caseEvidenceItem(w, iamCtxRequest(http.MethodGet, "/api/case-evidence/ev-1", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET evidence item = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.caseEvidenceItem(w, iamCtxRequest(http.MethodDelete, "/api/case-evidence/ev-1", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE evidence = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.caseEvidenceItem(w, iamCtxRequest(http.MethodDelete, "/api/case-evidence/ev-1", "", "admin-b", "admin", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant DELETE evidence = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.caseEvidenceItem(w, iamCtxRequest(http.MethodDelete, "/api/case-evidence/ev-1", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("DELETE evidence = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.caseEvidenceItem(w, iamCtxRequest(http.MethodDelete, "/api/case-evidence/ev-1", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second DELETE evidence = %d", w.Code)
	}
	if len(st.audits) != 3 || st.audits[0].Action != "CASE_EVIDENCE_ADD" || st.audits[1].Action != "CASE_EVIDENCE_ADD" || st.audits[2].Action != "CASE_EVIDENCE_DELETE" {
		t.Fatalf("evidence audits = %+v", st.audits)
	}
	if !strings.Contains(st.audits[0].Details, "evidence_id=ev-1 case_id=case-a kind=note") || !strings.Contains(st.audits[2].Details, "evidence_id=ev-1") {
		t.Fatalf("evidence audit details = %+v", st.audits)
	}
}
