package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type riskRegisterMockStore struct {
	*handlerMockStore
	entries map[string][]store.RiskRegisterEntry
	nextID  int
	audits  []store.AuditLog
}

func newRiskRegisterMockStore() *riskRegisterMockStore {
	return &riskRegisterMockStore{handlerMockStore: &handlerMockStore{}, entries: map[string][]store.RiskRegisterEntry{}}
}

func (m *riskRegisterMockStore) ListRiskRegisterEntries(_ context.Context, tenantID string, filter store.RiskRegisterFilter) ([]store.RiskRegisterEntry, error) {
	var out []store.RiskRegisterEntry
	for _, e := range m.entries[tenantID] {
		if filter.Status != "" && e.Status != filter.Status {
			continue
		}
		if filter.Owner != "" && e.Owner != filter.Owner {
			continue
		}
		if filter.MinScore > 0 && e.Score < filter.MinScore {
			continue
		}
		if filter.Query != "" && !strings.Contains(strings.ToLower(e.Title+e.Description+e.Category+e.Owner), strings.ToLower(filter.Query)) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func (m *riskRegisterMockStore) GetRiskRegisterEntry(_ context.Context, tenantID, entryID string) (*store.RiskRegisterEntry, error) {
	for i := range m.entries[tenantID] {
		if m.entries[tenantID][i].EntryID == entryID {
			e := m.entries[tenantID][i]
			return &e, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *riskRegisterMockStore) CreateRiskRegisterEntry(_ context.Context, e *store.RiskRegisterEntry) (*store.RiskRegisterEntry, error) {
	m.nextID++
	saved := *e
	saved.EntryID = fmt.Sprintf("risk-%d", m.nextID)
	saved.Score = saved.Likelihood * saved.Impact
	saved.CreatedAt = time.Now().UTC()
	saved.UpdatedAt = saved.CreatedAt
	m.entries[saved.TenantID] = append(m.entries[saved.TenantID], saved)
	return &saved, nil
}

func (m *riskRegisterMockStore) UpdateRiskRegisterEntry(_ context.Context, e *store.RiskRegisterEntry) (*store.RiskRegisterEntry, error) {
	for i := range m.entries[e.TenantID] {
		if m.entries[e.TenantID][i].EntryID == e.EntryID {
			saved := *e
			saved.Score = saved.Likelihood * saved.Impact
			saved.CreatedAt = m.entries[e.TenantID][i].CreatedAt
			saved.UpdatedAt = time.Now().UTC()
			m.entries[e.TenantID][i] = saved
			return &saved, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *riskRegisterMockStore) DeleteRiskRegisterEntry(_ context.Context, tenantID, entryID string) (bool, error) {
	rows := m.entries[tenantID]
	for i := range rows {
		if rows[i].EntryID == entryID {
			m.entries[tenantID] = append(rows[:i], rows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (m *riskRegisterMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestRiskRegisterCRUDValidationFiltersAndAudit(t *testing.T) {
	st := newRiskRegisterMockStore()
	st.entries["tenant-a"] = []store.RiskRegisterEntry{
		{EntryID: "risk-old", TenantID: "tenant-a", Title: "Old TLS", Status: "open", Likelihood: 2, Impact: 2, Score: 4, Owner: "alice"},
	}
	st.entries["tenant-b"] = []store.RiskRegisterEntry{
		{EntryID: "risk-other", TenantID: "tenant-b", Title: "Other tenant", Status: "open", Likelihood: 5, Impact: 5, Score: 25},
	}
	api := &API{store: st}

	// List + filters + tenant isolation.
	w := httptest.NewRecorder()
	api.riskRegisterCollection(w, iamCtxRequest(http.MethodGet, "/api/risk-register", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), "Old TLS") || strings.Contains(w.Body.String(), "Other tenant") {
		t.Fatalf("list = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	for _, query := range []string{"?status=open", "?owner=alice", "?min_score=4", "?q=tls"} {
		w = httptest.NewRecorder()
		api.riskRegisterCollection(w, iamCtxRequest(http.MethodGet, "/api/risk-register"+query, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" {
			t.Fatalf("filter %q = %d %q %s", query, w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
		}
	}
	for _, query := range []string{"?status=bogus", "?min_score=0", "?min_score=26", "?min_score=x", "?q=" + strings.Repeat("q", 201)} {
		w = httptest.NewRecorder()
		api.riskRegisterCollection(w, iamCtxRequest(http.MethodGet, "/api/risk-register"+query, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad filter %q = %d", query, w.Code)
		}
	}

	body := `{"title":"RSA-1024 key","description":"Legacy","category":"cryptographic","owner":"bob","likelihood":4,"impact":5,"treatment":"Rotate","asset_ref":"host-1","finding_id":"f-1","review_due_at":"2027-06-01T00:00:00Z"}`
	// Viewer cannot create.
	w = httptest.NewRecorder()
	api.riskRegisterCollection(w, iamCtxRequest(http.MethodPost, "/api/risk-register", body, "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST = %d", w.Code)
	}
	// Validation failures.
	for _, bad := range []string{
		`not-json`,
		`{"title":"","likelihood":3,"impact":3}`,
		`{"title":"x","likelihood":0,"impact":3}`,
		`{"title":"x","likelihood":6,"impact":3}`,
		`{"title":"x","likelihood":3,"impact":6}`,
		`{"title":"x","likelihood":3,"impact":3,"status":"bogus"}`,
		fmt.Sprintf(`{"title":"%s","likelihood":3,"impact":3}`, strings.Repeat("t", 201)),
		fmt.Sprintf(`{"title":"x","description":"%s","likelihood":3,"impact":3}`, strings.Repeat("d", 2001)),
		`{"title":"x","likelihood":3,"impact":3,"review_due_at":"tomorrow"}`,
	} {
		w = httptest.NewRecorder()
		api.riskRegisterCollection(w, iamCtxRequest(http.MethodPost, "/api/risk-register", bad, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	// Create.
	w = httptest.NewRecorder()
	api.riskRegisterCollection(w, iamCtxRequest(http.MethodPost, "/api/risk-register", body, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"entry_id":"risk-1"`) || !strings.Contains(w.Body.String(), `"score":20`) || !strings.Contains(w.Body.String(), `"status":"open"`) || !strings.Contains(w.Body.String(), `"created_by":"op-a"`) || !strings.Contains(w.Body.String(), `"updated_by":"op-a"`) {
		t.Fatalf("create response = %s", w.Body.String())
	}
	if len(st.audits) != 1 || st.audits[0].Action != "RISK_REGISTER_CREATE" || !strings.Contains(st.audits[0].Details, "entry_id=risk-1 score=20") {
		t.Fatalf("create audit = %+v", st.audits)
	}

	// GET single + tenant isolation.
	w = httptest.NewRecorder()
	api.riskRegisterItem(w, iamCtxRequest(http.MethodGet, "/api/risk-register/risk-1", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "RSA-1024 key") {
		t.Fatalf("get = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.riskRegisterItem(w, iamCtxRequest(http.MethodGet, "/api/risk-register/risk-other", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get = %d", w.Code)
	}

	// Update status/score + validation + viewer restriction.
	updateBody := `{"title":"RSA-1024 key","description":"Legacy","category":"cryptographic","owner":"bob","status":"mitigated","likelihood":2,"impact":4,"treatment":"Rotated"}`
	w = httptest.NewRecorder()
	api.riskRegisterItem(w, iamCtxRequest(http.MethodPut, "/api/risk-register/risk-1", updateBody, "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.riskRegisterItem(w, iamCtxRequest(http.MethodPut, "/api/risk-register/risk-1", `{"title":"x","likelihood":3,"impact":3}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PUT missing status = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.riskRegisterItem(w, iamCtxRequest(http.MethodPut, "/api/risk-register/risk-1", updateBody, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"score":8`) || !strings.Contains(w.Body.String(), `"status":"mitigated"`) {
		t.Fatalf("update = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.riskRegisterItem(w, iamCtxRequest(http.MethodPut, "/api/risk-register/risk-other", updateBody, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant update = %d", w.Code)
	}

	// Delete + tenant isolation.
	w = httptest.NewRecorder()
	api.riskRegisterItem(w, iamCtxRequest(http.MethodDelete, "/api/risk-register/risk-other", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.riskRegisterItem(w, iamCtxRequest(http.MethodDelete, "/api/risk-register/risk-1", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	if len(st.audits) != 3 || st.audits[1].Action != "RISK_REGISTER_UPDATE" || st.audits[2].Action != "RISK_REGISTER_DELETE" {
		t.Fatalf("audits = %+v", st.audits)
	}
}
