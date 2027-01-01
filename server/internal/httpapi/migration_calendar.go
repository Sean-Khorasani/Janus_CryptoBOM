package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

// evaluateMigrationWindows checks whether active mitigation windows permit a
// non-dry-run migration command at now. Active windows use half-open intervals
// [starts_at, ends_at) so touching windows never overlap. Blackout windows
// always block active migrations; when enforceMaintenance is true, at least one
// maintenance window must also be active. Returns (code, message) on refusal
// and ("", "") when allowed.
func evaluateMigrationWindows(windows []store.MitigationWindow, enforceMaintenance bool, now time.Time) (code, msg string) {
	blackouts := []store.MitigationWindow{}
	maintenanceActive := false
	for _, w := range windows {
		if now.Before(w.StartsAt) || !now.Before(w.EndsAt) {
			continue
		}
		switch w.Kind {
		case "blackout":
			blackouts = append(blackouts, w)
		case "maintenance":
			maintenanceActive = true
		}
	}
	if len(blackouts) > 0 {
		sort.Slice(blackouts, func(i, j int) bool { return blackouts[i].Label < blackouts[j].Label })
		b := blackouts[0]
		return "migration_blackout_window", fmt.Sprintf("active migration blocked by blackout window %q (ends at %s)", b.Label, b.EndsAt.UTC().Format(time.RFC3339))
	}
	if enforceMaintenance && !maintenanceActive {
		return "outside_maintenance_window", "active migration blocked: current time is outside all maintenance windows for this tenant"
	}
	return "", ""
}

// checkActiveMigrationWindow gates non-dry-run migration enqueues against the
// tenant's mitigation/maintenance/blackout calendar and settings. Fail-closed
// on lookup errors so a database error cannot bypass an active blackout.
// Returns (0, "") when allowed, otherwise (httpStatus, userMessage).
func (a *API) checkActiveMigrationWindow(ctx context.Context, tenant, actor, source, hostUUID string, auditFn func(*store.AuditLog)) (int, string, string) {
	now := time.Now().UTC()
	windows, err := a.store.ListMitigationWindows(ctx, tenant, &now, &now)
	if err != nil {
		a.recordMigrationWindowBlock(ctx, tenant, actor, source, hostUUID, "window_lookup_error", auditFn)
		return http.StatusServiceUnavailable, "migration_window_unavailable", "maintenance window lookup failed; active migration refused"
	}
	settings, err := a.store.GetTenantSettings(ctx, tenant)
	if err != nil {
		a.recordMigrationWindowBlock(ctx, tenant, actor, source, hostUUID, "settings_lookup_error", auditFn)
		return http.StatusServiceUnavailable, "migration_window_unavailable", "tenant maintenance window settings lookup failed; active migration refused"
	}
	enforceMaint := settings != nil && settings.EnforceMaintenanceWindows
	code, msg := evaluateMigrationWindows(windows, enforceMaint, now)
	if code != "" {
		a.recordMigrationWindowBlock(ctx, tenant, actor, source, hostUUID, code, auditFn)
		return http.StatusConflict, code, msg
	}
	return 0, "", ""
}

func (a *API) recordMigrationWindowBlock(ctx context.Context, tenant, actor, source, hostUUID, reason string, auditFn func(*store.AuditLog)) {
	if auditFn == nil {
		return
	}
	auditFn(&store.AuditLog{
		Username: actor,
		Action:   "MIGRATION_WINDOW_BLOCKED",
		TenantID: strings.TrimSpace(tenant),
		Details:  fmt.Sprintf("source=%s host=%s reason=%s", source, hostUUID, reason),
	})
}
