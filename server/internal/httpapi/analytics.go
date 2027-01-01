package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

// postureSnapshot handles POST /api/analytics/snapshot: captures a tenant
// posture snapshot for trend reporting (operator/admin; audit-logged).
func (a *API) postureSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !canWriteRequest(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "capturing posture snapshots requires operator or admin role"})
		return
	}
	tenant := TenantFromContext(r.Context())
	snap, err := a.store.CapturePostureSnapshot(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "POSTURE_SNAPSHOT_CAPTURE",
		Details: fmt.Sprintf("tenant=%s snapshot_id=%d score=%d assets=%d findings=%d",
			tenant, snap.SnapshotID, snap.ReadinessScore, snap.Assets, snap.Findings),
	})
	writeJSON(w, http.StatusCreated, snap)
}

// postureTrends handles GET /api/analytics/trends: chronological tenant
// posture snapshots within a day window plus first-to-last deltas.
func (a *API) postureTrends(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	days := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 365 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "days must be an integer between 1 and 365"})
			return
		}
		days = n
	}
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 1000"})
			return
		}
		limit = n
	}
	tenant := TenantFromContext(r.Context())
	until := time.Now().UTC()
	since := until.AddDate(0, 0, -days)
	points, err := a.store.ListPostureSnapshots(r.Context(), tenant, since, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	if points == nil {
		points = []store.PostureSnapshot{}
	}
	var delta *store.PostureDelta
	if len(points) >= 2 {
		first := points[0]
		last := points[len(points)-1]
		delta = &store.PostureDelta{
			Assets:           last.Assets - first.Assets,
			Components:       last.Components - first.Components,
			Findings:         last.Findings - first.Findings,
			CriticalFindings: last.CriticalFindings - first.CriticalFindings,
			HighFindings:     last.HighFindings - first.HighFindings,
			MediumFindings:   last.MediumFindings - first.MediumFindings,
			LowFindings:      last.LowFindings - first.LowFindings,
			OpenMigrations:   last.OpenMigrations - first.OpenMigrations,
			StalledAgents:    last.StalledAgents - first.StalledAgents,
			ReadinessScore:   last.ReadinessScore - first.ReadinessScore,
		}
	}
	windows, err := a.store.ListMitigationWindows(r.Context(), tenant, &since, &until)
	if err != nil {
		writeError(w, err)
		return
	}
	if windows == nil {
		windows = []store.MitigationWindow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_id":          tenant,
		"days":               days,
		"since":              since,
		"until":              until,
		"points":             points,
		"deltas":             delta,
		"mitigation_windows": windows,
	})
}

// scanDiff handles GET /api/analytics/scan-diff: tenant-scoped comparison of
// two scans for a host (latest two scans when from/to are omitted).
func (a *API) scanDiff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	hostUUID := strings.TrimSpace(r.URL.Query().Get("host_uuid"))
	if hostUUID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid is required"})
		return
	}
	from := strings.TrimSpace(r.URL.Query().Get("from"))
	to := strings.TrimSpace(r.URL.Query().Get("to"))
	if (from == "") != (to == "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from and to must be provided together"})
		return
	}
	if from != "" && from == to {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from and to scans must differ"})
		return
	}
	tenant, ok := a.assetTenantCheck(w, r, hostUUID)
	if !ok {
		return
	}
	diff, err := a.store.ScanDiff(r.Context(), tenant, hostUUID, from, to)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotEnoughScans):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least two scans are required for this host"})
		case errors.Is(err, store.ErrScanNotFound), errors.Is(err, pgx.ErrNoRows):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan not found"})
		default:
			writeError(w, err)
		}
		return
	}
	if diff == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan diff unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, diff)
}
