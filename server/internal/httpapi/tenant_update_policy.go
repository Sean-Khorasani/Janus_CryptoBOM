package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

var (
	updateChannelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	utcClockPattern      = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
)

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
		if pol.TargetGroupIDs == nil {
			pol.TargetGroupIDs = []string{}
		}
		pol.TenantID = tenant
		writeJSON(w, http.StatusOK, pol)
	case http.MethodPut:
		if !isAdminRequest(r) {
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
		if current.TargetGroupIDs == nil {
			current.TargetGroupIDs = []string{}
		}
		var body struct {
			Channel          *string   `json:"channel"`
			RolloutPercent   *int      `json:"rollout_percent"`
			Paused           *bool     `json:"paused"`
			MaintenanceStart *string   `json:"maintenance_start"`
			MaintenanceEnd   *string   `json:"maintenance_end"`
			TargetGroupIDs   *[]string `json:"target_group_ids"`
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
		if body.MaintenanceStart != nil {
			current.MaintenanceStart = strings.TrimSpace(*body.MaintenanceStart)
		}
		if body.MaintenanceEnd != nil {
			current.MaintenanceEnd = strings.TrimSpace(*body.MaintenanceEnd)
		}
		if current.MaintenanceStart == "" || current.MaintenanceEnd == "" {
			if current.MaintenanceStart != "" || current.MaintenanceEnd != "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "maintenance_start and maintenance_end must be set together (or both empty)"})
				return
			}
		} else {
			if !utcClockPattern.MatchString(current.MaintenanceStart) || !utcClockPattern.MatchString(current.MaintenanceEnd) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "maintenance_start and maintenance_end must be UTC HH:MM (00:00-23:59)"})
				return
			}
			if current.MaintenanceStart == current.MaintenanceEnd {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "maintenance_start and maintenance_end must differ"})
				return
			}
		}
		if body.TargetGroupIDs != nil {
			if len(*body.TargetGroupIDs) > 50 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_group_ids must contain at most 50 entries"})
				return
			}
			ids := []string{}
			seen := map[string]bool{}
			for _, raw := range *body.TargetGroupIDs {
				id := strings.TrimSpace(raw)
				if id == "" || len(id) > 128 || hasControlRune(id) {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_group_ids entries must be 1-128 characters without control characters"})
					return
				}
				if !seen[id] {
					seen[id] = true
					ids = append(ids, id)
				}
			}
			groups, gerr := a.store.ListAgentGroupsForTenant(ctx, tenant)
			if gerr != nil {
				writeError(w, gerr)
				return
			}
			known := map[string]bool{}
			for _, g := range groups {
				known[g.GroupID] = true
			}
			for _, id := range ids {
				if !known[id] {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown target_group_ids entry: " + id})
					return
				}
			}
			current.TargetGroupIDs = ids
		}
		if err := a.store.UpsertAgentUpdatePolicy(ctx, tenant, current, actor); err != nil {
			writeError(w, err)
			return
		}
		current.TenantID = tenant
		current.UpdatedBy = actor
		targetGroups := "all"
		if len(current.TargetGroupIDs) > 0 {
			targetGroups = strings.Join(current.TargetGroupIDs, ",")
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "AGENT_UPDATE_POLICY_UPDATE",
			Details: "tenant=" + tenant + " channel=" + current.Channel +
				" rollout_percent=" + intStr(int64(current.RolloutPercent)) +
				" paused=" + boolStr(current.Paused) +
				" maintenance=" + current.MaintenanceStart + "-" + current.MaintenanceEnd +
				" target_groups=" + targetGroups,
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
	if pol.TargetGroupIDs == nil {
		pol.TargetGroupIDs = []string{}
	}
	pol.TenantID = tenant
	return pol
}

// agentUpdateRolloutEligible applies the tenant rollout policy: paused
// rollouts deny all, channel mismatch (empty requested channel defaults to
// "stable") denies, 0% denies, 100% allows, and intermediate percentages use
// a deterministic host_uuid + version + channel bucket (0..99).
func agentUpdateRolloutEligible(pol *store.AgentUpdatePolicy, hostUUID, requestedChannel, recommendedVersion string) bool {
	return agentUpdateRolloutEligibleAt(pol, hostUUID, requestedChannel, recommendedVersion, time.Now().UTC())
}

// agentMaintenanceWindowOpen reports whether nowUTC falls inside the policy's
// optional UTC maintenance window. Windows may wrap midnight (start > end).
// An unset/empty window is always open.
func agentMaintenanceWindowOpen(pol *store.AgentUpdatePolicy, nowUTC time.Time) bool {
	if pol == nil || pol.MaintenanceStart == "" || pol.MaintenanceEnd == "" {
		return true
	}
	if !utcClockPattern.MatchString(pol.MaintenanceStart) || !utcClockPattern.MatchString(pol.MaintenanceEnd) {
		return true
	}
	parse := func(s string) int {
		h := int(s[0]-'0')*10 + int(s[1]-'0')
		m := int(s[3]-'0')*10 + int(s[4]-'0')
		return h*60 + m
	}
	start, end := parse(pol.MaintenanceStart), parse(pol.MaintenanceEnd)
	if start == end {
		return true
	}
	cur := nowUTC.UTC().Hour()*60 + nowUTC.UTC().Minute()
	if start < end {
		return cur >= start && cur < end
	}
	return cur >= start || cur < end
}

func agentUpdateRolloutEligibleAt(pol *store.AgentUpdatePolicy, hostUUID, requestedChannel, recommendedVersion string, nowUTC time.Time) bool {
	return agentUpdateRolloutEligibleWithGroups(pol, hostUUID, requestedChannel, recommendedVersion, nowUTC, nil)
}

func agentUpdateRolloutEligibleWithGroups(pol *store.AgentUpdatePolicy, hostUUID, requestedChannel, recommendedVersion string, nowUTC time.Time, hostGroupIDs []string) bool {
	if pol == nil {
		return true
	}
	if pol.Paused {
		return false
	}
	if !agentMaintenanceWindowOpen(pol, nowUTC) {
		return false
	}
	channel := strings.ToLower(strings.TrimSpace(requestedChannel))
	if channel == "" {
		channel = "stable"
	}
	if pol.Channel != "" && !strings.EqualFold(channel, pol.Channel) {
		return false
	}
	if len(pol.TargetGroupIDs) > 0 {
		matched := false
		for _, want := range pol.TargetGroupIDs {
			for _, have := range hostGroupIDs {
				if have == want {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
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
