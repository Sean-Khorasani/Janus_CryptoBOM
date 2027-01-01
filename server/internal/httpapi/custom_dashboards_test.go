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

type customDashboardMockStore struct {
	*handlerMockStore
	dashboards map[string][]store.CustomDashboard
	nextID     int
	audits     []store.AuditLog
}

func newCustomDashboardMockStore() *customDashboardMockStore {
	return &customDashboardMockStore{handlerMockStore: &handlerMockStore{}, dashboards: map[string][]store.CustomDashboard{}}
}

func (m *customDashboardMockStore) ListCustomDashboards(_ context.Context, tenantID string) ([]store.CustomDashboard, error) {
	return append([]store.CustomDashboard(nil), m.dashboards[tenantID]...), nil
}

func (m *customDashboardMockStore) GetCustomDashboard(_ context.Context, tenantID, dashboardID string) (*store.CustomDashboard, error) {
	for i := range m.dashboards[tenantID] {
		if m.dashboards[tenantID][i].DashboardID == dashboardID {
			d := m.dashboards[tenantID][i]
			return &d, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *customDashboardMockStore) CreateCustomDashboard(_ context.Context, d *store.CustomDashboard) (*store.CustomDashboard, error) {
	m.nextID++
	saved := *d
	saved.DashboardID = fmt.Sprintf("dash-%d", m.nextID)
	saved.CreatedAt = time.Now().UTC()
	saved.UpdatedAt = saved.CreatedAt
	m.dashboards[saved.TenantID] = append(m.dashboards[saved.TenantID], saved)
	return &saved, nil
}

func (m *customDashboardMockStore) UpdateCustomDashboard(_ context.Context, d *store.CustomDashboard) (*store.CustomDashboard, error) {
	for i := range m.dashboards[d.TenantID] {
		if m.dashboards[d.TenantID][i].DashboardID == d.DashboardID {
			saved := *d
			saved.CreatedBy = m.dashboards[d.TenantID][i].CreatedBy
			saved.CreatedAt = m.dashboards[d.TenantID][i].CreatedAt
			saved.UpdatedAt = time.Now().UTC()
			m.dashboards[d.TenantID][i] = saved
			return &saved, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *customDashboardMockStore) DeleteCustomDashboard(_ context.Context, tenantID, dashboardID string) (bool, error) {
	rows := m.dashboards[tenantID]
	for i := range rows {
		if rows[i].DashboardID == dashboardID {
			m.dashboards[tenantID] = append(rows[:i], rows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (m *customDashboardMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestCustomDashboardsCRUDValidationAndAudit(t *testing.T) {
	st := newCustomDashboardMockStore()
	st.dashboards["tenant-a"] = []store.CustomDashboard{
		{DashboardID: "dash-existing", TenantID: "tenant-a", Name: "Existing view", Widgets: []store.DashboardWidget{{Type: "overview", Width: "full"}}},
	}
	st.dashboards["tenant-b"] = []store.CustomDashboard{
		{DashboardID: "dash-other", TenantID: "tenant-b", Name: "Other view", Widgets: []store.DashboardWidget{{Type: "overview", Width: "full"}}},
	}
	api := &API{store: st}

	// List is tenant-scoped and reports filtered count.
	w := httptest.NewRecorder()
	api.customDashboards(w, iamCtxRequest(http.MethodGet, "/api/dashboards", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), "Existing view") || strings.Contains(w.Body.String(), "Other view") {
		t.Fatalf("list = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	body := `{"name":"Exec board","description":"Monthly posture","widgets":[{"type":"overview","title":"Posture","width":"full"},{"type":"risk_register"}]}`
	w = httptest.NewRecorder()
	api.customDashboards(w, iamCtxRequest(http.MethodPost, "/api/dashboards", body, "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST = %d", w.Code)
	}

	tooMany := make([]string, 31)
	for i := range tooMany {
		tooMany[i] = `{"type":"overview"}`
	}
	for _, bad := range []string{
		`not-json`,
		`{"name":"","widgets":[{"type":"overview"}]}`,
		fmt.Sprintf(`{"name":"%s","widgets":[{"type":"overview"}]}`, strings.Repeat("n", 121)),
		fmt.Sprintf(`{"name":"x","description":"%s","widgets":[{"type":"overview"}]}`, strings.Repeat("d", 513)),
		`{"name":"x","widgets":[]}`,
		`{"name":"x","widgets":[{"type":"bogus"}]}`,
		`{"name":"x","widgets":[{"type":"overview","width":"third"}]}`,
		fmt.Sprintf(`{"name":"x","widgets":[{"type":"overview","title":"%s"}]}`, strings.Repeat("w", 121)),
		`{"name":"x","widgets":[` + strings.Join(tooMany, ",") + `]}`,
	} {
		w = httptest.NewRecorder()
		api.customDashboards(w, iamCtxRequest(http.MethodPost, "/api/dashboards", bad, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Duplicate name conflict.
	w = httptest.NewRecorder()
	api.customDashboards(w, iamCtxRequest(http.MethodPost, "/api/dashboards", `{"name":"Existing view","widgets":[{"type":"overview"}]}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate POST = %d %s", w.Code, w.Body.String())
	}

	// Create normalizes widget width and records actor/audit.
	w = httptest.NewRecorder()
	api.customDashboards(w, iamCtxRequest(http.MethodPost, "/api/dashboards", body, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	resp := w.Body.String()
	if !strings.Contains(resp, `"dashboard_id":"dash-1"`) || !strings.Contains(resp, `"created_by":"op-a"`) || !strings.Contains(resp, `"updated_by":"op-a"`) || !strings.Contains(resp, `"width":"full"`) {
		t.Fatalf("create response = %s", resp)
	}
	if !strings.Contains(resp, `"title":"Posture"`) || !strings.Contains(resp, `"type":"risk_register"`) {
		t.Fatalf("create widgets = %s", resp)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "DASHBOARD_CREATE" || !strings.Contains(st.audits[0].Details, "dashboard_id=dash-1 name=Exec board widgets=2") {
		t.Fatalf("create audit = %+v", st.audits)
	}

	// GET single and tenant isolation.
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodGet, "/api/dashboards/dash-1", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Exec board") {
		t.Fatalf("get = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodGet, "/api/dashboards/dash-other", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get = %d", w.Code)
	}

	updateBody := `{"name":"Exec board v2","description":"Updated","widgets":[{"type":"compliance_matrix","title":"Matrix"}]}`
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodPut, "/api/dashboards/dash-1", updateBody, "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodPut, "/api/dashboards/dash-1", `{"name":"x","widgets":[]}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid PUT = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodPut, "/api/dashboards/missing", updateBody, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing PUT = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodPut, "/api/dashboards/dash-1", `{"name":"Existing view","widgets":[{"type":"overview"}]}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("rename conflict PUT = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodPut, "/api/dashboards/dash-1", updateBody, "op-b", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"Exec board v2"`) || !strings.Contains(w.Body.String(), `"width":"full"`) || !strings.Contains(w.Body.String(), `"updated_by":"op-b"`) {
		t.Fatalf("update = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodPut, "/api/dashboards/dash-other", updateBody, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant update = %d", w.Code)
	}

	// Delete + tenant isolation.
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodDelete, "/api/dashboards/dash-other", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodDelete, "/api/dashboards/dash-1", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	if len(st.audits) != 3 || st.audits[1].Action != "DASHBOARD_UPDATE" || st.audits[2].Action != "DASHBOARD_DELETE" || !strings.Contains(st.audits[2].Details, "dashboard_id=dash-1") {
		t.Fatalf("audits = %+v", st.audits)
	}
}

func TestCustomDashboardsPerTenantLimit(t *testing.T) {
	st := newCustomDashboardMockStore()
	for i := 0; i < maxDashboardsPerTenant; i++ {
		st.dashboards["tenant-a"] = append(st.dashboards["tenant-a"], store.CustomDashboard{
			DashboardID: fmt.Sprintf("dash-%d", i), TenantID: "tenant-a",
			Name: fmt.Sprintf("View %d", i), Widgets: []store.DashboardWidget{{Type: "overview", Width: "full"}},
		})
	}
	api := &API{store: st}
	w := httptest.NewRecorder()
	api.customDashboards(w, iamCtxRequest(http.MethodPost, "/api/dashboards", `{"name":"Overflow","widgets":[{"type":"overview"}]}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "dashboard limit reached (50)") {
		t.Fatalf("limit POST = %d %s", w.Code, w.Body.String())
	}
	// Another tenant still has room.
	w = httptest.NewRecorder()
	api.customDashboards(w, iamCtxRequest(http.MethodPost, "/api/dashboards", `{"name":"Tenant B view","widgets":[{"type":"overview"}]}`, "op-b", "operator", "tenant-b"))
	if w.Code != http.StatusCreated {
		t.Fatalf("tenant-b POST = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.customDashboards(w, iamCtxRequest(http.MethodPatch, "/api/dashboards", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH collection = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.customDashboardItem(w, iamCtxRequest(http.MethodPost, "/api/dashboards/dash-0", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST item = %d", w.Code)
	}
}
