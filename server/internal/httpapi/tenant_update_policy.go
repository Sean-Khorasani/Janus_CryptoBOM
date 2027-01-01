package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/janus-cbom/janus/server/internal/store"
)

var updateChannelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// tenantUpdatePolicy handles GET/PUT /api/tenant/update-policy: per-tenant
// agent auto-update rollout policy (channel, rollout percentage, pause).
// GET is available to any authenticated caller in the tenant; PUT is admin.
func (a *API) tenantUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		pol, err := a.store.GetAgentUpdatePolicy(ctx, tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if pol == nil {
			pol = store.DefaultAgentUpdatePolicy(tenant)
		}
		if pol.Channel == "" {
			pol.Channel = "stable"
		}
		pol.TenantID = tenant
		writeJSON(w, http.StatusOK, pol)
	case http.MethodPut:
		if role, _ := r.Context().Value(RoleContextKey).(string); role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "changing the agent update policy requires admin role"})
			return
		}
		current, err := a.store.GetAgentUpdatePolicy(ctx, tenant)
		if err != nil && current == nil {
			writeError(w, err)
			return
		}
		if current == nil {
			current = store.DefaultAgentUpdatePolicy(tenant)
		}
		if current.Channel == "" {
			current.Channel = "stable"
		}
		var body struct {
			Channel        *string `json:"channel"`
			RolloutPercent *int    `json:"rollout_percent"`
			Paused         *bool   `json:"paused"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if body.Channel != nil {
			ch := strings.ToLower(strings.TrimSpace(*body.Channel))
			if !updateChannelPattern.MatchString(ch) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "channel must match ^[a-z0-9][a-z0-9_-]{0,31}$"})
				return
			}
			current.Channel = ch
		}
		if body.RolloutPercent != nil {
			if *body.RolloutPercent < 0 || *body.RolloutPercent > 100 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rollout_percent must be between 0 and 100"})
				return
			}
			current.RolloutPercent = *body.RolloutPercent
		}
		if body.Paused != nil {
			current.Paused = *body.Paused
		}
		if err := a.store.UpsertAgentUpdatePolicy(ctx, tenant, current, actor); err != nil {
			writeError(w, err)
			return
		}
		current.TenantID = tenant
		current.UpdatedBy = actor
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "AGENT_UPDATE_POLICY_UPDATE",
			Details: "tenant=" + tenant + " channel=" + current.Channel +
				" rollout_percent=" + intStr(int64(current.RolloutPercent)) +
				" paused=" + boolStr(current.Paused),
		})
		writeJSON(w, http.StatusOK, current)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func (a *API) agentUpdatePolicyForRequest(r *http.Request) *store.AgentUpdatePolicy {
	ctx := r.Context()
	// Agent-auth requests do not carry a tenant context; resolve the tenant
	// from the host asset instead of falling back to TenantFromContext's
	// default-tenant fallback.
	tenant, _ := ctx.Value(TenantContextKey).(string)
	if tenant == "" {
		if host := strings.TrimSpace(r.URL.Query().Get("host_uuid")); host != "" {
			if t, err := a.store.AssetTenant(ctx, host); err == nil && t != "" {
				tenant = t
			}
		}
	}
	if tenant == "" {
		tenant = "default"
	}
	pol, err := a.store.GetAgentUpdatePolicy(ctx, tenant)
	if err != nil || pol == nil {
		return store.DefaultAgentUpdatePolicy(tenant)
	}
	if pol.Channel == "" {
		pol.Channel = "stable"
	}
	pol.TenantID = tenant
	return pol
}

// agentUpdateRolloutEligible applies the tenant rollout policy: paused
// rollouts deny all, channel mismatch (empty requested channel defaults to
// "stable") denies, 0% denies, 100% allows, and intermediate percentages use
// a deterministic host_uuid + version + channel bucket (0..99).
func agentUpdateRolloutEligible(pol *store.AgentUpdatePolicy, hostUUID, requestedChannel, recommendedVersion string) bool {
	if pol == nil {
		return true
	}
	if pol.Paused {
		return false
	}
	channel := strings.ToLower(strings.TrimSpace(requestedChannel))
	if channel == "" {
		channel = "stable"
	}
	if pol.Channel != "" && !strings.EqualFold(channel, pol.Channel) {
		return false
	}
	if pol.RolloutPercent <= 0 {
		return false
	}
	if pol.RolloutPercent >= 100 {
		return true
	}
	sum := sha256.Sum256([]byte(hostUUID + ":" + recommendedVersion + ":" + pol.Channel))
	bucket := (int(sum[0])<<8 | int(sum[1])) % 100
	return bucket < pol.RolloutPercent
}
