package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

// enqueueRecipeCommand builds and persists a signed migration command carrying
// a deterministic recipe payload. Active runs pass through the same
// maintenance-window, change-ticket and m-of-n approval gates as LLM-assisted
// commands; dry-run commands skip those gates.
func (a *API) enqueueRecipeCommand(ctx context.Context, action crisis.Action, dryRun bool, changeTicket, actor string) (*pb.MigrationCommand, int, string) {
	payload := strings.TrimSpace(string(action.RecipePayload))
	if payload == "" || !json.Valid([]byte(payload)) {
		return nil, http.StatusUnprocessableEntity, "recipe action has no valid deterministic payload"
	}
	if strings.TrimSpace(action.HostUUID) == "" || strings.TrimSpace(action.Service) == "" || strings.TrimSpace(action.ConfigPath) == "" {
		return nil, http.StatusUnprocessableEntity, "recipe action is missing host, service or config path"
	}
	tenant := TenantFromContext(ctx)
	if tenant == "" {
		tenant = "default"
	}
	if !dryRun {
		if status, _, msg := a.checkActiveMigrationWindow(ctx, tenant, actor, "crisis_recipe", action.HostUUID, func(al *store.AuditLog) { insertAuditFor(ctx, a.store, al) }); status != 0 {
			return nil, status, msg
		}
		if status, _, msg := a.checkActiveMigrationChangeTicket(ctx, tenant, actor, "crisis_recipe", action.HostUUID, changeTicket, func(al *store.AuditLog) { insertAuditFor(ctx, a.store, al) }); status != 0 {
			return nil, status, msg
		}
	}
	requiredApprovals := 0
	if !dryRun {
		policyApprovals, err := a.lookupMigrationApprovalRequirement(ctx, tenant)
		if err != nil {
			return nil, http.StatusServiceUnavailable, "migration approval policy lookup failed; active migration refused"
		}
		requiredApprovals = policyApprovals
	}
	profile := strings.TrimSpace(action.MigrationProfile)
	if profile == "" {
		profile = "crisis-recipe"
	}
	hash, _ := a.store.GetLatestConfigHash(ctx, action.HostUUID, action.ConfigPath)
	ap := a.activeProfileForTenant(ctx)
	cmd := a.orch.BuildCommand(action.HostUUID, action.Service, profile, action.ConfigPath, payload, hash, dryRun, ap.PreferredKEM, ap.PreferredSignature)
	_, approvalStatus, err := a.insertMigrationCommandForTenant(ctx, cmd, tenant, requiredApprovals, actor, changeTicket)
	if err != nil {
		return nil, http.StatusInternalServerError, "internal server error"
	}
	details := fmt.Sprintf("recipe_id=%s recipe_version=%d host=%s service=%s config=%s command=%s dry_run=%t",
		action.RecipeID, action.RecipeVersion, action.HostUUID, action.Service, action.ConfigPath, cmd.CommandId, dryRun)
	if changeTicket != "" {
		details += " change_ticket=" + changeTicket
	}
	if requiredApprovals > 0 && !dryRun {
		details += fmt.Sprintf(" approval_status=%s approval_required=%d", approvalStatus, requiredApprovals)
	}
	insertAuditFor(ctx, a.store, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_RECIPE_ENQUEUE",
		Details:  details,
	})
	if a.wsHub != nil {
		a.wsHub.BroadcastTenant(tenant, "migration_enqueued", map[string]string{
			"command_id":     cmd.CommandId,
			"host_uuid":      cmd.HostUuid,
			"target_service": cmd.TargetService,
			"recipe_id":      action.RecipeID,
			"dry_run":        fmt.Sprintf("%t", dryRun),
		})
	}
	return cmd, http.StatusAccepted, ""
}
