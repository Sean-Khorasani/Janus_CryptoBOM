package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

type auditTenantMockStore struct {
	handlerMockStore
	mu       sync.Mutex
	seq      int64
	logs     map[string][]store.AuditLog
	inserted []store.AuditLog
}

func newAuditTenantMockStore() *auditTenantMockStore {
	return &auditTenantMockStore{logs: map[string][]store.AuditLog{}}
}

func (m *auditTenantMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	cp := *al
	if cp.Seq == 0 {
		cp.Seq = m.seq
	}
	al.Seq = cp.Seq
	m.inserted = append(m.inserted, cp)
	m.logs[cp.TenantID] = append(m.logs[cp.TenantID], cp)
	return nil
}

func (m *auditTenantMockStore) ListAuditLogsByTenant(_ context.Context, tenantID string, limit int) ([]store.AuditLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.logs[tenantID]
	if limit > 0 && len(list) > limit {
		list = list[len(list)-limit:]
	}
	out := make([]store.AuditLog, len(list))
	copy(out, list)
	return out, nil
}

func (m *auditTenantMockStore) ListAuditLogsByTenantPage(_ context.Context, tenantID string, limit int, cursor *store.AuditLogCursor) ([]store.AuditLog, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.logs[tenantID]
	total := int64(len(list))
	filtered := make([]store.AuditLog, 0, len(list))
	for _, entry := range list {
		if cursor == nil || cursor.Seq <= 0 || entry.Seq < cursor.Seq {
			filtered = append(filtered, entry)
		}
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].Seq > filtered[j].Seq })
	if limit > 0 && len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return filtered, total, nil
}

func TestAuditLogsAreTenantScoped(t *testing.T) {
	st := newAuditTenantMockStore()
	api := &API{store: st}

	reqA := iamCtxRequest(http.MethodGet, "/api/audit-logs", "", "admin-a", "admin", "tenant-a")
	api.insertAudit(reqA, &store.AuditLog{Username: "admin-a", Action: "ACTION_A", Details: "only-a"})
	reqB := iamCtxRequest(http.MethodGet, "/api/audit-logs", "", "admin-b", "admin", "tenant-b")
	api.insertAudit(reqB, &store.AuditLog{Username: "admin-b", Action: "ACTION_B", Details: "only-b"})

	// A pre-existing caller without explicit TenantID defaults to the default tenant.
	insertAuditFor(context.Background(), st, &store.AuditLog{Username: "legacy", Action: "ACTION_DEFAULT", Details: "legacy"})

	if len(st.inserted) != 3 || st.inserted[0].TenantID != "tenant-a" || st.inserted[1].TenantID != "tenant-b" || st.inserted[2].TenantID != "default" {
		t.Fatalf("inserted tenant ids = %+v", []store.AuditLog{st.inserted[0], st.inserted[1], st.inserted[2]})
	}

	// JSON listing only returns entries for the caller's tenant.
	req := iamCtxRequest(http.MethodGet, "/api/audit-logs", "", "admin-a", "admin", "tenant-a")
	w := httptest.NewRecorder()
	api.auditLogs(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("list audit logs: got %d", w.Code)
	}
	var listed []store.AuditLog
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].Action != "ACTION_A" || listed[0].TenantID != "tenant-a" {
		t.Fatalf("tenant-a audit listing = %+v", listed)
	}
	if strings.Contains(w.Body.String(), "ACTION_B") || strings.Contains(w.Body.String(), "ACTION_DEFAULT") {
		t.Fatalf("tenant-a audit listing leaked other tenants: %s", w.Body.String())
	}

	// CSV export is tenant-scoped too.
	req = iamCtxRequest(http.MethodGet, "/api/export/audit?format=csv", "", "admin-b", "admin", "tenant-b")
	w = httptest.NewRecorder()
	api.exportAuditLog(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("export audit logs: got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "ACTION_B") || strings.Contains(body, "ACTION_A") || strings.Contains(body, "ACTION_DEFAULT") {
		t.Fatalf("tenant-b audit export = %q", body)
	}

	// loginAudit preserves the resolved local-user tenant for failed/successful logins.
	loginAudit(st, httptest.NewRequest(http.MethodPost, "/api/auth/login", nil), "local-b", "tenant-b", false, "bad_password")
	st.mu.Lock()
	last := st.inserted[len(st.inserted)-1]
	st.mu.Unlock()
	if last.Action != "LOGIN_FAILED" || last.TenantID != "tenant-b" {
		t.Fatalf("login audit entry = %+v", last)
	}
}

func TestAuditLogsCursorPagination(t *testing.T) {
	st := newAuditTenantMockStore()
	api := &API{store: st}
	for i := 1; i <= 5; i++ {
		if err := st.InsertAuditLog(context.Background(), &store.AuditLog{
			LogID: "log-a-" + string(rune('0'+i)), Username: "admin-a", Action: "ACTION_A" + string(rune('0'+i)),
			Details: "tenant-a entry", TenantID: "tenant-a",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.InsertAuditLog(context.Background(), &store.AuditLog{
		LogID: "log-b-1", Username: "admin-b", Action: "ACTION_B1", Details: "tenant-b entry", TenantID: "tenant-b",
	}); err != nil {
		t.Fatal(err)
	}
	get := func(path, tenant string) (*httptest.ResponseRecorder, []store.AuditLog) {
		t.Helper()
		rec := httptest.NewRecorder()
		api.auditLogs(rec, iamCtxRequest(http.MethodGet, path, "", "admin", "admin", tenant))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		var logs []store.AuditLog
		if err := json.Unmarshal(rec.Body.Bytes(), &logs); err != nil {
			t.Fatal(err)
		}
		return rec, logs
	}
	rec, page := get("/api/audit-logs?limit=2", "tenant-a")
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 2 ||
		page[0].Action != "ACTION_A5" || page[1].Action != "ACTION_A4" {
		t.Fatalf("audit page 1 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	cursor := rec.Header().Get("X-Next-Cursor")
	if cursor == "" {
		t.Fatal("audit page 1 missing X-Next-Cursor")
	}
	rec, page = get("/api/audit-logs?limit=2&cursor="+cursor, "tenant-a")
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 2 ||
		page[0].Action != "ACTION_A3" || page[1].Action != "ACTION_A2" {
		t.Fatalf("audit page 2 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	cursor = rec.Header().Get("X-Next-Cursor")
	if cursor == "" {
		t.Fatal("audit page 2 missing X-Next-Cursor")
	}
	rec, page = get("/api/audit-logs?limit=2&cursor="+cursor, "tenant-a")
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 1 || page[0].Action != "ACTION_A1" {
		t.Fatalf("audit page 3 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	if rec.Header().Get("X-Next-Cursor") != "" {
		t.Fatalf("short final audit page returned cursor %q", rec.Header().Get("X-Next-Cursor"))
	}
	// Default page returns all entries for the tenant without a next cursor.
	rec, page = get("/api/audit-logs", "tenant-a")
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 5 || rec.Header().Get("X-Next-Cursor") != "" {
		t.Fatalf("default audit page len=%d total=%q next=%q", len(page), rec.Header().Get("X-Total-Count"), rec.Header().Get("X-Next-Cursor"))
	}
	// Tenant isolation.
	rec, page = get("/api/audit-logs?limit=2", "tenant-b")
	if rec.Header().Get("X-Total-Count") != "1" || len(page) != 1 || page[0].Action != "ACTION_B1" {
		t.Fatalf("tenant-b audit page = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	for _, path := range []string{
		"/api/audit-logs?limit=0",
		"/api/audit-logs?limit=501",
		"/api/audit-logs?limit=abc",
		"/api/audit-logs?cursor=a",
		"/api/audit-logs?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"bad","seq":2}`)),
		"/api/audit-logs?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"v1","seq":0}`)),
	} {
		rec := httptest.NewRecorder()
		api.auditLogs(rec, iamCtxRequest(http.MethodGet, path, "", "admin", "admin", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid %q = %d %s", path, rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	api.auditLogs(rec, iamCtxRequest(http.MethodPost, "/api/audit-logs", "{}", "admin", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST audit logs = %d", rec.Code)
	}
}
