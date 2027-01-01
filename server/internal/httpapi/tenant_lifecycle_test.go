package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type tenantLifecycleMockStore struct {
	*handlerMockStore
	tenants    map[string]*store.Tenant
	audits     []store.AuditLog
	blockedErr error
}

func newTenantLifecycleMockStore() *tenantLifecycleMockStore {
	return &tenantLifecycleMockStore{
		handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}},
		tenants: map[string]*store.Tenant{
			"default":  {TenantID: "default", Name: "Default", Status: "active"},
			"tenant-a": {TenantID: "tenant-a", Name: "Tenant A", Status: "active"},
			"tenant-b": {TenantID: "tenant-b", Name: "Tenant B", Status: "archived"},
			"tenant-c": {TenantID: "tenant-c", Name: "Tenant C", Status: "purged"},
		},
	}
}

func (m *tenantLifecycleMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func (m *tenantLifecycleMockStore) GetCredentialOverride(_ context.Context, _ string) ([]byte, time.Time, bool, error) {
	return nil, time.Time{}, false, nil
}

func (m *tenantLifecycleMockStore) GetLocalUser(_ context.Context, _ string) (*store.LocalUser, error) {
	return nil, pgx.ErrNoRows
}

func (m *tenantLifecycleMockStore) GetTenant(_ context.Context, tenantID string) (*store.Tenant, error) {
	t, ok := m.tenants[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	c := *t
	return &c, nil
}

func (m *tenantLifecycleMockStore) SetTenantStatus(_ context.Context, tenantID, status string) (*store.Tenant, error) {
	t, ok := m.tenants[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	t.Status = status
	c := *t
	return &c, nil
}

func (m *tenantLifecycleMockStore) TenantBlocked(_ context.Context, tenantID string) (bool, error) {
	if m.blockedErr != nil {
		return false, m.blockedErr
	}
	t, ok := m.tenants[tenantID]
	if !ok {
		return false, nil
	}
	return t.Status == "archived" || t.Status == "purged", nil
}

func TestTenantArchiveRestoreLifecycleAndAudit(t *testing.T) {
	st := newTenantLifecycleMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	archive := RequireRole([]string{"admin"})(http.HandlerFunc(api.tenantArchive))
	restore := RequireRole([]string{"admin"})(http.HandlerFunc(api.tenantRestore))

	// Role/method/confirmation validation.
	for _, role := range []string{"viewer", "operator"} {
		rec := scimDo(t, archive, http.MethodPost, "/api/tenant/archive?confirm=tenant-a", "", "u", role, "tenant-a")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s archive: got %d, want 403", role, rec.Code)
		}
		rec = scimDo(t, restore, http.MethodPost, "/api/tenant/restore?confirm=tenant-b", "", "u", role, "tenant-b")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s restore: got %d, want 403", role, rec.Code)
		}
	}
	for _, tc := range []struct {
		h      http.Handler
		path   string
		method string
		tenant string
		body   string
		want   int
	}{
		{archive, "/api/tenant/archive", http.MethodGet, "tenant-a", "", http.StatusMethodNotAllowed},
		{restore, "/api/tenant/restore", http.MethodGet, "tenant-b", "", http.StatusMethodNotAllowed},
		{archive, "/api/tenant/archive", http.MethodPost, "tenant-a", "", http.StatusBadRequest},
		{archive, "/api/tenant/archive?confirm=tenant-b", http.MethodPost, "tenant-a", "", http.StatusBadRequest},
		{archive, "/api/tenant/archive?confirm=default", http.MethodPost, "default", "{}", http.StatusConflict},
		{archive, "/api/tenant/archive?confirm=tenant-c", http.MethodPost, "tenant-c", "{}", http.StatusConflict},
		{restore, "/api/tenant/restore", http.MethodPost, "tenant-b", "", http.StatusBadRequest},
		{restore, "/api/tenant/restore?confirm=tenant-a", http.MethodPost, "tenant-b", "", http.StatusBadRequest},
		{restore, "/api/tenant/restore?confirm=tenant-c", http.MethodPost, "tenant-c", "{}", http.StatusConflict},
		{restore, "/api/tenant/restore?confirm=tenant-a", http.MethodPost, "tenant-a", "{}", http.StatusConflict},
		{archive, "/api/tenant/archive?confirm=missing", http.MethodPost, "missing", "{}", http.StatusNotFound},
	} {
		rec := scimDo(t, tc.h, tc.method, tc.path, tc.body, "admin-a", "admin", tc.tenant)
		if rec.Code != tc.want {
			t.Fatalf("%s %s as %s: got %d, want %d (%s)", tc.method, tc.path, tc.tenant, rec.Code, tc.want, rec.Body.String())
		}
	}
	if st.tenants["tenant-a"].Status != "active" || len(st.audits) != 0 {
		t.Fatalf("failed guards mutated state: tenant=%+v audits=%+v", st.tenants["tenant-a"], st.audits)
	}

	// Archive tenant-a with query confirmation.
	rec := scimDo(t, archive, http.MethodPost, "/api/tenant/archive?confirm=tenant-a", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("archive tenant-a: %d %s", rec.Code, rec.Body.String())
	}
	var tenant store.Tenant
	if err := json.Unmarshal(rec.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}
	if tenant.TenantID != "tenant-a" || tenant.Status != "archived" || st.tenants["tenant-a"].Status != "archived" {
		t.Fatalf("archived tenant = %+v stored=%+v", tenant, st.tenants["tenant-a"])
	}
	// Re-archiving is rejected and does not duplicate audit entries.
	rec = scimDo(t, archive, http.MethodPost, "/api/tenant/archive?confirm=tenant-a", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("repeat archive: got %d, want 409", rec.Code)
	}
	// Restore tenant-a with body confirmation.
	rec = scimDo(t, restore, http.MethodPost, "/api/tenant/restore", `{"confirm":"tenant-a"}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("restore tenant-a: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}
	if tenant.Status != "active" || st.tenants["tenant-a"].Status != "active" {
		t.Fatalf("restored tenant = %+v", tenant)
	}
	// Restoring an already active tenant is rejected.
	rec = scimDo(t, restore, http.MethodPost, "/api/tenant/restore?confirm=tenant-a", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("restore active: got %d, want 409", rec.Code)
	}
	// tenant-b starts archived; restore works with query confirmation.
	rec = scimDo(t, restore, http.MethodPost, "/api/tenant/restore?confirm=tenant-b", "", "admin-b", "admin", "tenant-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("restore tenant-b: %d %s", rec.Code, rec.Body.String())
	}
	if st.tenants["tenant-b"].Status != "active" {
		t.Fatalf("tenant-b status = %q", st.tenants["tenant-b"].Status)
	}

	actions := []string{}
	for _, al := range st.audits {
		actions = append(actions, al.Action+"|"+al.TenantID+"|"+al.Username+"|"+al.Details)
	}
	if len(actions) != 3 {
		t.Fatalf("audits = %v", actions)
	}
	if !strings.HasPrefix(actions[0], "TENANT_ARCHIVE|tenant-a|admin-a|tenant=tenant-a") ||
		!strings.HasPrefix(actions[1], "TENANT_RESTORE|tenant-a|admin-a|tenant=tenant-a") ||
		!strings.HasPrefix(actions[2], "TENANT_RESTORE|tenant-b|admin-b|tenant=tenant-b") {
		t.Fatalf("audit details = %v", actions)
	}
}

func TestTenantStatusGuardBlocksArchivedAndPurgedTenants(t *testing.T) {
	st := newTenantLifecycleMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	guarded := api.tenantStatusGuard(next)

	for _, tc := range []struct {
		method, path, tenant string
		want                 int
	}{
		{http.MethodGet, "/api/assets", "tenant-b", http.StatusForbidden},
		{http.MethodGet, "/api/assets", "tenant-c", http.StatusForbidden},
		{http.MethodPost, "/api/tenant/data", "tenant-b", http.StatusForbidden},
		{http.MethodPost, "/api/tenant/restore", "tenant-b", http.StatusOK},
		{http.MethodGet, "/api/tenant/data-export", "tenant-b", http.StatusOK},
		{http.MethodDelete, "/api/tenant/data", "tenant-b", http.StatusOK},
		{http.MethodGet, "/api/assets", "tenant-a", http.StatusOK},
		{http.MethodGet, "/api/assets", "default", http.StatusOK},
	} {
		called = 0
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, iamCtxRequest(tc.method, tc.path, "", "u", "admin", tc.tenant))
		if rec.Code != tc.want {
			t.Fatalf("%s %s as %s: got %d, want %d (%s)", tc.method, tc.path, tc.tenant, rec.Code, tc.want, rec.Body.String())
		}
		if tc.tenant == "tenant-b" && tc.want == http.StatusForbidden {
			if called != 0 || !strings.Contains(rec.Body.String(), "archived") {
				t.Fatalf("blocked request reached next or missing message: called=%d body=%s", called, rec.Body.String())
			}
		}
	}
	// Store lookup errors fail open (the API handler/DB layer handles them).
	st.blockedErr = errors.New("db down")
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, iamCtxRequest(http.MethodGet, "/api/assets", "", "u", "viewer", "tenant-b"))
	if rec.Code != http.StatusOK {
		t.Fatalf("guard store error should fail open: got %d", rec.Code)
	}
}

func TestLoginRejectsArchivedTenant(t *testing.T) {
	st := newTenantLifecycleMockStore()
	st.tenants["tenant-b"].Status = "active"
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-battery-staple"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	creds := []config.Credential{
		{Username: "admin-a", Role: "admin", TenantID: "tenant-a", Hash: hash},
		{Username: "admin-b", Role: "admin", TenantID: "tenant-b", Hash: hash},
	}
	handler := LoginHandler([]byte("0123456789abcdef0123456789abcdef"), false, creds, st)
	// Archive tenant-a; login must be rejected with 403 and audited.
	st.tenants["tenant-a"].Status = "archived"
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin-a","password":"correct-horse-battery-staple"}`))
	handler(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "archived") {
		t.Fatalf("archived tenant login: got %d (%s)", rec.Code, rec.Body.String())
	}
	foundAudit := false
	for _, al := range st.audits {
		if al.Action == "LOGIN_FAILED" && al.TenantID == "tenant-a" && strings.Contains(al.Details, "tenant_archived") {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("archived login not audited: %+v", st.audits)
	}
	// Active tenant still logs in and receives a token scoped to tenant-b.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin-b","password":"correct-horse-battery-staple"}`))
	handler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("active tenant login: got %d (%s)", rec.Code, rec.Body.String())
	}
	var resp LoginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	_, role, tenant, _, err := VerifyToken(resp.Token, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil || role != "admin" || tenant != "tenant-b" {
		t.Fatalf("token claims = role=%q tenant=%q err=%v", role, tenant, err)
	}
	// Purged tenants are also denied.
	st.tenants["tenant-b"].Status = "purged"
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin-b","password":"correct-horse-battery-staple"}`))
	handler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("purged tenant login: got %d, want 403", rec.Code)
	}
}
