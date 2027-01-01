package httpapi

import (
	"net/http"
	"time"
)

// migrationCommandStatus handles GET /api/migrations/status: a read-only,
// tenant-scoped migration command dashboard with state/delivery/approval
// counts, in-flight and stalled command rows, and recent active failures.
func (a *API) migrationCommandStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	dashboard, err := a.store.GetMigrationCommandDashboard(r.Context(), tenant, time.Now().UTC())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, dashboard)
}
