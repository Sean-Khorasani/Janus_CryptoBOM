package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/janus-cbom/janus/server/internal/store"
)

const maxMigrationChangeTicket = 128

// normalizeMigrationChangeTicket trims and validates an ITSM change ticket
// reference carried by a migration command. Empty is valid (whether a ticket
// is mandatory is a tenant policy decision enforced separately).
func normalizeMigrationChangeTicket(raw string) (string, string) {
	ticket := strings.TrimSpace(raw)
	if utf8.RuneCountInString(ticket) > maxMigrationChangeTicket {
		return "", fmt.Sprintf("change_ticket must be at most %d characters", maxMigrationChangeTicket)
	}
	for _, r := range ticket {
		if unicode.IsControl(r) {
			return "", "change_ticket must not contain control characters"
		}
	}
	return ticket, ""
}

// checkActiveMigrationChangeTicket enforces the tenant require_change_ticket
// policy for non-dry-run migration commands. A supplied ticket always
// satisfies the policy; when no ticket is supplied the tenant settings are
// consulted and lookup errors fail closed so a database failure cannot bypass
// an active ITSM linkage requirement. Returns (0, "", "") when allowed.
func (a *API) checkActiveMigrationChangeTicket(ctx context.Context, tenant, actor, source, hostUUID, changeTicket string, auditFn func(*store.AuditLog)) (int, string, string) {
	if changeTicket != "" {
		return 0, "", ""
	}
	settings, err := a.store.GetTenantSettings(ctx, tenant)
	if err != nil {
		a.recordMigrationChangeTicketBlock(ctx, tenant, actor, source, hostUUID, "settings_lookup_error", auditFn)
		return http.StatusServiceUnavailable, "migration_change_ticket_unavailable", "tenant change ticket settings lookup failed; active migration refused"
	}
	if settings != nil && settings.RequireChangeTicket {
		a.recordMigrationChangeTicketBlock(ctx, tenant, actor, source, hostUUID, "missing_change_ticket", auditFn)
		return http.StatusConflict, "migration_change_ticket_required", "active migration requires an ITSM change ticket (change_ticket)"
	}
	return 0, "", ""
}

func (a *API) recordMigrationChangeTicketBlock(ctx context.Context, tenant, actor, source, hostUUID, reason string, auditFn func(*store.AuditLog)) {
	if auditFn == nil {
		return
	}
	auditFn(&store.AuditLog{
		Username: actor,
		Action:   "MIGRATION_CHANGE_TICKET_BLOCKED",
		TenantID: strings.TrimSpace(tenant),
		Details:  fmt.Sprintf("source=%s host=%s reason=%s", source, hostUUID, reason),
	})
}
