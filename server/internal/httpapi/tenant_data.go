package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

// tenantDataExport handles GET /api/tenant/data-export (admin only): returns a
// JSON DSAR/portability bundle for the caller's tenant. Secret hashes/keys are
// stripped server-side by the store; the export itself is audit-logged.
func (a *API) tenantDataExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "TENANT_DATA_EXPORT",
		Details:  "tenant=" + tenant,
	})
	exp, err := a.store.ExportTenantData(ctx, tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tenant not found"})
			return
		}
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "janus-tenant-"+tenant+"-export.json"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(exp)
}

func formatTenantPurgeCounts(counts map[string]int64) string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		if counts[k] == 0 {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%d", k, counts[k])
	}
	if b.Len() == 0 {
		return "none"
	}
	return b.String()
}

// tenantDataDelete handles DELETE /api/tenant/data?confirm=<tenant_id> (admin
// only): irreversibly purges the caller tenant's operational data in one
// transaction. The audit log and a tenant tombstone (status=purged) are
// retained; the default tenant cannot be purged. Confirmation may also be
// supplied as {"confirm":"<tenant_id>"} in the request body.
func (a *API) tenantDataDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	if tenant == "default" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot purge the default tenant"})
		return
	}
	confirm := strings.TrimSpace(r.URL.Query().Get("confirm"))
	if confirm == "" && r.Body != nil {
		var body struct {
			Confirm string `json:"confirm"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err == nil {
			confirm = strings.TrimSpace(body.Confirm)
		}
	}
	if confirm == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "confirm is required and must equal the caller tenant id"})
		return
	}
	if confirm != tenant {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "confirm must equal the caller tenant id"})
		return
	}
	counts, err := a.store.PurgeTenantData(ctx, tenant)
	if err != nil {
		if errors.Is(err, store.ErrTenantLegalHold) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "tenant is under legal hold; release legal hold before purging"})
			return
		}
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tenant not found"})
			return
		}
		writeError(w, err)
		return
	}
	// audit_logs are retained as the tamper-evident compliance trail.
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "TENANT_DATA_PURGE",
		Details:  "tenant=" + tenant + " deleted=" + formatTenantPurgeCounts(counts),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "purged",
		"tenant_id":      tenant,
		"deleted":        counts,
		"audit_retained": true,
	})
}
