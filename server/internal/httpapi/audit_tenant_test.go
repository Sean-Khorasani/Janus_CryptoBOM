package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

type auditTenantMockStore struct {
	handlerMockStore
	mu       sync.Mutex
	logs     map[string][]store.AuditLog
	inserted []store.AuditLog
}

func newAuditTenantMockStore() *auditTenantMockStore {
	return &auditTenantMockStore{logs: map[string][]store.AuditLog{}}
}

func (m *auditTenantMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inserted = append(m.inserted, *al)
	m.logs[al.TenantID] = append(m.logs[al.TenantID], *al)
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
