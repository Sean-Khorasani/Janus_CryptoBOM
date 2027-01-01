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

	"github.com/janus-cbom/janus/server/internal/store"
)

type tenantDataMockStore struct {
	*iamMockStore
	export       *store.TenantDataExport
	exportErr    error
	purgeCounts  map[string]int64
	purgeErr     error
	lastExportID string
	lastPurgeID  string
}

func newTenantDataMockStore() *tenantDataMockStore {
	return &tenantDataMockStore{
		iamMockStore: newIAMMockStore(),
		export: &store.TenantDataExport{
			ExportVersion: 1,
			ExportedAt:    time.Now().UTC(),
			TenantID:      "tenant-a",
			LocalUsers:    json.RawMessage(`[{"username":"alice","role":"viewer"}]`),
			Notes:         "test export",
		},
		purgeCounts: map[string]int64{"assets": 2, "local_users": 1, "audit_logs_retained": 0},
	}
}

func (m *tenantDataMockStore) ExportTenantData(_ context.Context, tenantID string) (*store.TenantDataExport, error) {
	m.lastExportID = tenantID
	if m.exportErr != nil {
		return nil, m.exportErr
	}
	return m.export, nil
}

func (m *tenantDataMockStore) PurgeTenantData(_ context.Context, tenantID string) (map[string]int64, error) {
	m.lastPurgeID = tenantID
	if m.purgeErr != nil {
		return nil, m.purgeErr
	}
	return m.purgeCounts, nil
}

func TestTenantDataExportAdminTenantScopedAudited(t *testing.T) {
	st := newTenantDataMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.tenantDataExport))

	// Non-admin roles are forbidden by the route gate.
	for _, role := range []string{"viewer", "operator"} {
		rec := scimDo(t, h, http.MethodGet, "/api/tenant/data-export", "", "u", role, "tenant-a")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s export: got %d, want 403", role, rec.Code)
		}
	}
	// Wrong method.
	rec := scimDo(t, h, http.MethodPost, "/api/tenant/data-export", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST export: got %d, want 405", rec.Code)
	}

	// Admin gets an attachment with no-store caching and the tenant bundle.
	rec = scimDo(t, h, http.MethodGet, "/api/tenant/data-export", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin export: %d %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("export Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, "janus-tenant-tenant-a-export.json") {
		t.Fatalf("export Content-Disposition = %q", cd)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("export Cache-Control = %q", cc)
	}
	var exp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &exp); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if exp["export_version"] != float64(1) || exp["tenant_id"] != "tenant-a" {
		t.Fatalf("export body = %v", exp)
	}
	if got := st.lastExportID; got != "tenant-a" {
		t.Fatalf("store called with tenant %q, want tenant-a", got)
	}
	// Export event audited in the caller tenant.
	found := false
	for _, al := range st.audit {
		if al.Action == "TENANT_DATA_EXPORT" && al.TenantID == "tenant-a" && al.Username == "admin-a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing TENANT_DATA_EXPORT audit entry: %+v", st.audit)
	}

	// A caller from another tenant exports only their own tenant id.
	rec = scimDo(t, h, http.MethodGet, "/api/tenant/data-export", "", "admin-b", "admin", "tenant-b")
	if rec.Code != http.StatusOK || st.lastExportID != "tenant-b" {
		t.Fatalf("tenant-b export: rc=%d store_tenant=%q", rec.Code, st.lastExportID)
	}
	for _, al := range st.audit {
		if al.Action == "TENANT_DATA_EXPORT" && al.TenantID == "tenant-b" && al.Username != "admin-b" {
			t.Fatalf("tenant-b export audit wrong actor: %+v", al)
		}
	}

	// Unknown tenant -> 404; unexpected store failure -> 500.
	st.exportErr = pgx.ErrNoRows
	rec = scimDo(t, h, http.MethodGet, "/api/tenant/data-export", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing tenant export: got %d, want 404", rec.Code)
	}
	st.exportErr = errors.New("db unavailable")
	rec = scimDo(t, h, http.MethodGet, "/api/tenant/data-export", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("failed tenant export: got %d, want 500", rec.Code)
	}
}

func TestTenantDataPurgeGuardsAndAudit(t *testing.T) {
	st := newTenantDataMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.tenantDataDelete))

	// Non-admin roles are forbidden.
	for _, role := range []string{"viewer", "operator"} {
		rec := scimDo(t, h, http.MethodDelete, "/api/tenant/data?confirm=tenant-a", "", "u", role, "tenant-a")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s purge: got %d, want 403", role, rec.Code)
		}
	}
	// Wrong method.
	rec := scimDo(t, h, http.MethodPost, "/api/tenant/data?confirm=tenant-a", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST purge: got %d, want 405", rec.Code)
	}
	// Missing / mismatched confirmation.
	for _, path := range []string{
		"/api/tenant/data",
		"/api/tenant/data?confirm=",
		"/api/tenant/data?confirm=tenant-b",
		"/api/tenant/data?confirm=default",
	} {
		rec = scimDo(t, h, http.MethodDelete, path, "", "admin-a", "admin", "tenant-a")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("purge %q: got %d, want 400 (%s)", path, rec.Code, rec.Body.String())
		}
	}
	if st.lastPurgeID != "" {
		t.Fatalf("purge store called despite bad confirmation: %q", st.lastPurgeID)
	}
	// Default tenant can never be purged.
	rec = scimDo(t, h, http.MethodDelete, "/api/tenant/data?confirm=default", "", "admin", "admin", "default")
	if rec.Code != http.StatusConflict {
		t.Fatalf("default tenant purge: got %d, want 409", rec.Code)
	}
	if st.lastPurgeID != "" {
		t.Fatalf("purge store called for default tenant")
	}

	// Query confirmation purges the caller tenant and returns counts.
	rec = scimDo(t, h, http.MethodDelete, "/api/tenant/data?confirm=tenant-a", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("purge tenant-a: %d %s", rec.Code, rec.Body.String())
	}
	if st.lastPurgeID != "tenant-a" {
		t.Fatalf("purge called with %q, want tenant-a", st.lastPurgeID)
	}
	var resp struct {
		Status  string           `json:"status"`
		Tenant  string           `json:"tenant_id"`
		Deleted map[string]int64 `json:"deleted"`
		Audit   bool             `json:"audit_retained"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "purged" || resp.Tenant != "tenant-a" || resp.Deleted["assets"] != 2 || !resp.Audit {
		t.Fatalf("purge response = %+v", resp)
	}
	foundAudit := false
	for _, al := range st.audit {
		if al.Action == "TENANT_DATA_PURGE" && al.TenantID == "tenant-a" && al.Username == "admin-a" {
			foundAudit = true
			if !strings.Contains(al.Details, "tenant=tenant-a") || !strings.Contains(al.Details, "assets=2") || !strings.Contains(al.Details, "local_users=1") {
				t.Fatalf("purge audit details = %q", al.Details)
			}
			if strings.Contains(al.Details, "audit_logs_retained") {
				t.Fatalf("purge audit included zero-count key: %q", al.Details)
			}
		}
	}
	if !foundAudit {
		t.Fatalf("missing TENANT_DATA_PURGE audit entry: %+v", st.audit)
	}

	// Body confirmation also works for tenant-b.
	st.lastPurgeID = ""
	rec = httptest.NewRecorder()
	req := iamCtxRequest(http.MethodDelete, "/api/tenant/data", `{"confirm":"tenant-b"}`, "admin-b", "admin", "tenant-b")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || st.lastPurgeID != "tenant-b" {
		t.Fatalf("body-confirmed purge: rc=%d store_tenant=%q (%s)", rec.Code, st.lastPurgeID, rec.Body.String())
	}

	// Legal hold blocks purge with 409 before any deletion.
	st.purgeErr = store.ErrTenantLegalHold
	rec = scimDo(t, h, http.MethodDelete, "/api/tenant/data?confirm=tenant-a", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "legal hold") {
		t.Fatalf("legal hold purge: got %d, want 409 legal hold (%s)", rec.Code, rec.Body.String())
	}

	// Unknown tenant -> 404; unexpected failure -> 500.
	st.purgeErr = pgx.ErrNoRows
	rec = scimDo(t, h, http.MethodDelete, "/api/tenant/data?confirm=tenant-a", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing tenant purge: got %d, want 404", rec.Code)
	}
	st.purgeErr = errors.New("purge failed")
	rec = scimDo(t, h, http.MethodDelete, "/api/tenant/data?confirm=tenant-a", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("failed purge: got %d, want 500", rec.Code)
	}
}
