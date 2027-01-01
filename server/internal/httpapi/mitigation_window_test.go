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

type mitigationWindowMockStore struct {
	*handlerMockStore
	windows map[string][]store.MitigationWindow
	nextID  int
	audits  []store.AuditLog
}

func newMitigationWindowMockStore() *mitigationWindowMockStore {
	return &mitigationWindowMockStore{handlerMockStore: &handlerMockStore{}, windows: map[string][]store.MitigationWindow{}}
}

func (m *mitigationWindowMockStore) ListMitigationWindows(_ context.Context, tenantID string, from, to *time.Time) ([]store.MitigationWindow, error) {
	var out []store.MitigationWindow
	for _, w := range m.windows[tenantID] {
		if from != nil && w.EndsAt.Before(*from) {
			continue
		}
		if to != nil && w.StartsAt.After(*to) {
			continue
		}
		out = append(out, w)
	}
	return out, nil
}

func (m *mitigationWindowMockStore) CreateMitigationWindow(_ context.Context, w *store.MitigationWindow) (*store.MitigationWindow, error) {
	m.nextID++
	saved := *w
	saved.WindowID = fmt.Sprintf("win-%d", m.nextID)
	saved.CreatedAt = time.Now().UTC()
	m.windows[w.TenantID] = append(m.windows[w.TenantID], saved)
	return &saved, nil
}

func (m *mitigationWindowMockStore) DeleteMitigationWindow(_ context.Context, tenantID, windowID string) (bool, error) {
	rows := m.windows[tenantID]
	for i := range rows {
		if rows[i].WindowID == windowID {
			m.windows[tenantID] = append(rows[:i], rows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (m *mitigationWindowMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestMitigationWindowsCRUDValidationAndAudit(t *testing.T) {
	st := newMitigationWindowMockStore()
	start := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	st.windows["tenant-a"] = []store.MitigationWindow{
		{WindowID: "old", TenantID: "tenant-a", Label: "Old change", StartsAt: start.AddDate(0, -2, 0), EndsAt: start.AddDate(0, -2, 1)},
	}
	st.windows["tenant-b"] = []store.MitigationWindow{{WindowID: "other", TenantID: "tenant-b", Label: "Other", StartsAt: start, EndsAt: start.Add(time.Hour)}}
	api := &API{store: st}

	w := httptest.NewRecorder()
	api.mitigationWindows(w, iamCtxRequest(http.MethodGet, "/api/analytics/mitigation-windows", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || strings.Contains(w.Body.String(), "Other") {
		t.Fatalf("list = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.mitigationWindows(w, iamCtxRequest(http.MethodGet, "/api/analytics/mitigation-windows?from="+start.AddDate(0, 1, 0).Format(time.RFC3339), "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("future filter = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	for _, bad := range []string{"from=bad", "to=bad", "from=" + start.Add(time.Hour).Format(time.RFC3339) + "&to=" + start.Format(time.RFC3339)} {
		w = httptest.NewRecorder()
		api.mitigationWindows(w, iamCtxRequest(http.MethodGet, "/api/analytics/mitigation-windows?"+bad, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad filter %q = %d", bad, w.Code)
		}
	}

	body := fmt.Sprintf(`{"label":"Q1 migration","description":"planned freeze","starts_at":%q,"ends_at":%q}`,
		start.Format(time.RFC3339), start.Add(2*time.Hour).Format(time.RFC3339))
	w = httptest.NewRecorder()
	api.mitigationWindows(w, iamCtxRequest(http.MethodPost, "/api/analytics/mitigation-windows", body, "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST = %d", w.Code)
	}
	for _, bad := range []string{
		`not-json`,
		`{"label":" ","starts_at":"2027-01-10T12:00:00Z","ends_at":"2027-01-10T13:00:00Z"}`,
		fmt.Sprintf(`{"label":"x","description":"%s","starts_at":%q,"ends_at":%q}`, strings.Repeat("d", 513), start.Format(time.RFC3339), start.Add(time.Hour).Format(time.RFC3339)),
		`{"label":"x","starts_at":"bad","ends_at":"2027-01-10T13:00:00Z"}`,
		fmt.Sprintf(`{"label":"x","starts_at":%q,"ends_at":%q}`, start.Format(time.RFC3339), start.Format(time.RFC3339)),
	} {
		w = httptest.NewRecorder()
		api.mitigationWindows(w, iamCtxRequest(http.MethodPost, "/api/analytics/mitigation-windows", bad, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.mitigationWindows(w, iamCtxRequest(http.MethodPost, "/api/analytics/mitigation-windows", body, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"label":"Q1 migration"`) || !strings.Contains(w.Body.String(), `"window_id":"win-1"`) {
		t.Fatalf("create response = %s", w.Body.String())
	}
	if len(st.audits) != 1 || st.audits[0].Action != "MITIGATION_WINDOW_CREATE" || !strings.Contains(st.audits[0].Details, "window_id=win-1") {
		t.Fatalf("create audit = %+v", st.audits)
	}

	w = httptest.NewRecorder()
	api.mitigationWindowItem(w, iamCtxRequest(http.MethodDelete, "/api/analytics/mitigation-windows/other", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.mitigationWindowItem(w, iamCtxRequest(http.MethodDelete, "/api/analytics/mitigation-windows/win-1", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	if len(st.audits) != 2 || st.audits[1].Action != "MITIGATION_WINDOW_DELETE" {
		t.Fatalf("delete audit = %+v", st.audits)
	}
}
