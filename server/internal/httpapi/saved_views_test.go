package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type savedViewMockStore struct {
	*handlerMockStore
	views  map[string][]store.FindingSavedView
	audits []store.AuditLog
	nextID int
}

func newSavedViewMockStore() *savedViewMockStore {
	return &savedViewMockStore{
		handlerMockStore: &handlerMockStore{},
		views:            map[string][]store.FindingSavedView{},
	}
}

func (m *savedViewMockStore) ListFindingSavedViews(_ context.Context, tenantID string) ([]store.FindingSavedView, error) {
	return append([]store.FindingSavedView(nil), m.views[tenantID]...), nil
}

func (m *savedViewMockStore) UpsertFindingSavedView(_ context.Context, v *store.FindingSavedView, updatedBy string) (*store.FindingSavedView, error) {
	rows := m.views[v.TenantID]
	now := time.Now().UTC()
	for i := range rows {
		if rows[i].Name == v.Name {
			rows[i].Search = v.Search
			rows[i].SlaOnly = v.SlaOnly
			rows[i].MinConfidence = v.MinConfidence
			rows[i].SortCol = v.SortCol
			rows[i].SortDir = v.SortDir
			rows[i].UpdatedBy = updatedBy
			rows[i].UpdatedAt = now
			m.views[v.TenantID] = rows
			copyView := rows[i]
			return &copyView, nil
		}
	}
	m.nextID++
	saved := *v
	saved.ViewID = fmt.Sprintf("view-%d", m.nextID)
	saved.UpdatedBy = updatedBy
	saved.CreatedAt = now
	saved.UpdatedAt = now
	m.views[v.TenantID] = append(rows, saved)
	return &saved, nil
}

func (m *savedViewMockStore) DeleteFindingSavedView(_ context.Context, tenantID, viewID string) (bool, error) {
	rows := m.views[tenantID]
	for i := range rows {
		if rows[i].ViewID == viewID {
			m.views[tenantID] = append(rows[:i], rows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (m *savedViewMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestFindingSavedViewsListUpsertDeleteAndValidation(t *testing.T) {
	st := newSavedViewMockStore()
	st.views["tenant-b"] = []store.FindingSavedView{{ViewID: "other", TenantID: "tenant-b", Name: "Other tenant view"}}
	api := &API{store: st}

	// GET is tenant-scoped and always returns an array + total.
	w := httptest.NewRecorder()
	api.findingViews(w, iamCtxRequest(http.MethodGet, "/api/findings/views", "", "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("empty GET = %d %q %q", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	// Viewers cannot create shared views.
	body := `{"name":"Critical RSA","search":"rsa","sla_only":true,"min_confidence":0.7,"sort_col":"severity","sort_dir":"desc"}`
	w = httptest.NewRecorder()
	api.findingViews(w, iamCtxRequest(http.MethodPost, "/api/findings/views", body, "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST = %d %s", w.Code, w.Body.String())
	}

	// Validation rejects malformed fields.
	badBodies := []string{
		`{"name":"  "}`,
		`{"name":"` + strings.Repeat("x", 65) + `"}`,
		`{"name":"x","search":"` + strings.Repeat("s", 201) + `"}`,
		`{"name":"x","min_confidence":1.5}`,
		`{"name":"x","sort_col":"title","sort_dir":"asc"}`,
		`{"name":"x","sort_col":"severity","sort_dir":"sideways"}`,
		`{"name":"x","sort_col":"severity"}`,
	}
	for _, bad := range badBodies {
		w = httptest.NewRecorder()
		api.findingViews(w, iamCtxRequest(http.MethodPost, "/api/findings/views", bad, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid body %s: %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Operator creates a tenant-shared view; saving the same name updates it.
	w = httptest.NewRecorder()
	api.findingViews(w, iamCtxRequest(http.MethodPost, "/api/findings/views", body, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("create view = %d %s", w.Code, w.Body.String())
	}
	var created store.FindingSavedView
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ViewID == "" || created.TenantID != "tenant-a" || created.Name != "Critical RSA" ||
		created.Search != "rsa" || !created.SlaOnly || created.MinConfidence != 0.7 ||
		created.SortCol != "severity" || created.SortDir != "desc" || created.UpdatedBy != "op-a" {
		t.Fatalf("created view = %+v", created)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "FINDING_VIEW_SAVE" || strings.Contains(st.audits[0].Details, "rsa") {
		t.Fatalf("save audit = %+v", st.audits)
	}

	w = httptest.NewRecorder()
	api.findingViews(w, iamCtxRequest(http.MethodPost, "/api/findings/views",
		`{"name":"Critical RSA","search":"sha-1","min_confidence":0.5,"sort_col":"algorithm","sort_dir":"asc"}`,
		"admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("update view = %d %s", w.Code, w.Body.String())
	}
	var updated store.FindingSavedView
	if err := json.Unmarshal(w.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.ViewID != created.ViewID || updated.Search != "sha-1" || updated.MinConfidence != 0.5 ||
		updated.SortCol != "algorithm" || updated.UpdatedBy != "admin-a" || len(st.views["tenant-a"]) != 1 {
		t.Fatalf("updated view = %+v stored=%+v", updated, st.views["tenant-a"])
	}

	// Another tenant still sees only its own seed view; DELETE is tenant-scoped.
	w = httptest.NewRecorder()
	api.findingViews(w, iamCtxRequest(http.MethodGet, "/api/findings/views", "", "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), `"Critical RSA"`) || strings.Contains(w.Body.String(), "Other tenant view") {
		t.Fatalf("tenant-a GET = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.findingViewItem(w, iamCtxRequest(http.MethodDelete, "/api/findings/views/"+created.ViewID, "", "op-b", "operator", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant DELETE = %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	api.findingViewItem(w, iamCtxRequest(http.MethodDelete, "/api/findings/views/"+created.ViewID, "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("DELETE = %d %s", w.Code, w.Body.String())
	}
	lastAudit := st.audits[len(st.audits)-1]
	if lastAudit.Action != "FINDING_VIEW_DELETE" || !strings.Contains(lastAudit.Details, created.ViewID) {
		t.Fatalf("delete audit = %+v", lastAudit)
	}
	if len(st.views["tenant-a"]) != 0 || len(st.views["tenant-b"]) != 1 {
		t.Fatalf("post-delete views = %+v", st.views)
	}

	// Limit enforcement applies only to new names.
	many := newSavedViewMockStore()
	for i := 0; i < maxSavedViewsPerTenant; i++ {
		many.views["tenant-a"] = append(many.views["tenant-a"], store.FindingSavedView{ViewID: fmt.Sprintf("v-%d", i), TenantID: "tenant-a", Name: fmt.Sprintf("view-%d", i)})
	}
	limitAPI := &API{store: many}
	w = httptest.NewRecorder()
	limitAPI.findingViews(w, iamCtxRequest(http.MethodPost, "/api/findings/views", `{"name":"one too many"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("limit POST = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	limitAPI.findingViews(w, iamCtxRequest(http.MethodPost, "/api/findings/views", `{"name":"view-0","search":"updated"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("limit update existing = %d %s", w.Code, w.Body.String())
	}
}
