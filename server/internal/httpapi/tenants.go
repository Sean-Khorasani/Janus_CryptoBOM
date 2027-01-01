package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

// tenantIDPattern restricts tenant IDs to a safe slug (used in JWT claims, row filters, and
// config keys) — lowercase alphanumerics, dash, underscore.
var tenantIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// tenants handles GET (list) and POST (create) on /api/tenants (admin-only, WP-020).
// Tenants are the isolation boundaries that scope fleet/finding data per login.
func (a *API) tenants(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListTenants(r.Context())
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.Tenant{}
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var req struct {
			TenantID string `json:"tenant_id"`
			Name     string `json:"name"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		id := strings.TrimSpace(req.TenantID)
		if !tenantIDPattern.MatchString(id) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "tenant_id must match ^[a-z0-9][a-z0-9_-]{0,62}$"})
			return
		}
		t := &store.Tenant{TenantID: id, Name: strings.TrimSpace(req.Name), Status: "active"}
		if err := a.store.CreateTenant(r.Context(), t); err != nil {
			writeError(w, err)
			return
		}
		username, _ := r.Context().Value(UserContextKey).(string)
		if username == "" {
			username = "admin"
		}
		a.insertAudit(r, &store.AuditLog{
			Username: username,
			Action:   "TENANT_CREATE",
			Details:  "tenant_id=" + t.TenantID + " name=" + t.Name,
		})
		writeJSON(w, http.StatusCreated, t)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func tenantConfirm(w http.ResponseWriter, r *http.Request) string {
	confirm := strings.TrimSpace(r.URL.Query().Get("confirm"))
	if confirm == "" && r.Body != nil {
		var body struct {
			Confirm string `json:"confirm"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err == nil {
			confirm = strings.TrimSpace(body.Confirm)
		}
	}
	return confirm
}

// tenantArchive handles POST /api/tenant/archive (admin only): moves the
// caller's tenant to status=archived after explicit confirmation. Normal API
// and login access is blocked until restored; the default tenant cannot be
// archived. Requires ?confirm=<tenant_id> or JSON body {"confirm":"<id>"}.
func (a *API) tenantArchive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "default" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot archive the default tenant"})
		return
	}
	confirm := tenantConfirm(w, r)
	if confirm == "" || confirm != tenant {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "confirm is required and must equal the caller tenant id"})
		return
	}
	current, err := a.store.GetTenant(r.Context(), tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tenant not found"})
			return
		}
		writeError(w, err)
		return
	}
	if current.Status == "archived" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "tenant is already archived"})
		return
	}
	if current.Status == "purged" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot archive a purged tenant"})
		return
	}
	updated, err := a.store.SetTenantStatus(r.Context(), tenant, "archived")
	if err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "TENANT_ARCHIVE",
		Details:  "tenant=" + tenant,
	})
	writeJSON(w, http.StatusOK, updated)
}

// tenantRestore handles POST /api/tenant/restore (admin only): reactivates a
// previously archived caller tenant. Purged tenants cannot be restored.
// Allowed through the archived-tenant API guard so an existing admin token can
// restore the tenant.
func (a *API) tenantRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "default" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the default tenant is always active"})
		return
	}
	confirm := tenantConfirm(w, r)
	if confirm == "" || confirm != tenant {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "confirm is required and must equal the caller tenant id"})
		return
	}
	current, err := a.store.GetTenant(r.Context(), tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tenant not found"})
			return
		}
		writeError(w, err)
		return
	}
	if current.Status == "purged" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot restore a purged tenant"})
		return
	}
	if current.Status != "archived" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "tenant is not archived"})
		return
	}
	updated, err := a.store.SetTenantStatus(r.Context(), tenant, "active")
	if err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "TENANT_RESTORE",
		Details:  "tenant=" + tenant,
	})
	writeJSON(w, http.StatusOK, updated)
}

// tenantStatusGuard blocks normal API access for archived/purged tenants while
// keeping restore, DSAR export/delete reachable. Default/empty tenants skip the
// extra lookup.
func (a *API) tenantStatusGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant := TenantFromContext(r.Context())
		if tenant != "" && tenant != "default" {
			blocked, err := a.store.TenantBlocked(r.Context(), tenant)
			if err == nil && blocked {
				exempt := (r.URL.Path == "/api/tenant/restore" && r.Method == http.MethodPost) ||
					(r.URL.Path == "/api/tenant/data-export" && r.Method == http.MethodGet) ||
					(r.URL.Path == "/api/tenant/data" && r.Method == http.MethodDelete)
				if !exempt {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant is archived; restore the tenant before using the API"})
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
