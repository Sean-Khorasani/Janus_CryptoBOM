package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type fleetGroupRequest struct {
	GroupID               string   `json:"group_id"`
	Name                  string   `json:"name"`
	Description           string   `json:"description"`
	Priority              *int     `json:"priority"`
	Enabled               *bool    `json:"enabled"`
	ProfileID             string   `json:"profile_id"`
	MatchTags             []string `json:"match_tags"`
	MatchBusinessServices []string `json:"match_business_services"`
	MatchCriticalities    []string `json:"match_criticalities"`
	MatchOS               []string `json:"match_os"`
	StaticHostUUIDs       []string `json:"static_host_uuids"`
}

func hasControlRune(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}

func normalizeFleetGroupList(field string, items []string) ([]string, string) {
	if len(items) > 100 {
		return nil, field + " must contain at most 100 entries"
	}
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range items {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if utf8.RuneCountInString(value) > 128 {
			return nil, field + " entries must be at most 128 characters"
		}
		if hasControlRune(value) {
			return nil, field + " entries must not contain control characters"
		}
		key := strings.ToLower(value)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, value)
	}
	return out, ""
}

func fleetGroupRevisionFromRequest(r *http.Request, tenant string) (store.AgentGroup, string, int) {
	var req fleetGroupRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		return store.AgentGroup{}, "invalid JSON body", http.StatusBadRequest
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 128 || hasControlRune(name) {
		return store.AgentGroup{}, "name is required and must be at most 128 characters without control characters", http.StatusBadRequest
	}
	description := strings.TrimSpace(req.Description)
	if utf8.RuneCountInString(description) > 500 || hasControlRune(description) {
		return store.AgentGroup{}, "description must be at most 500 characters without control characters", http.StatusBadRequest
	}
	priority := 100
	if req.Priority != nil && *req.Priority != 0 {
		priority = *req.Priority
	}
	if priority < 1 || priority > 1000 {
		return store.AgentGroup{}, "priority must be between 1 and 1000", http.StatusBadRequest
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	tags, msg := normalizeFleetGroupList("match_tags", req.MatchTags)
	if msg != "" {
		return store.AgentGroup{}, msg, http.StatusBadRequest
	}
	services, msg := normalizeFleetGroupList("match_business_services", req.MatchBusinessServices)
	if msg != "" {
		return store.AgentGroup{}, msg, http.StatusBadRequest
	}
	criticalities, msg := normalizeFleetGroupList("match_criticalities", req.MatchCriticalities)
	if msg != "" {
		return store.AgentGroup{}, msg, http.StatusBadRequest
	}
	oses, msg := normalizeFleetGroupList("match_os", req.MatchOS)
	if msg != "" {
		return store.AgentGroup{}, msg, http.StatusBadRequest
	}
	hosts, msg := normalizeFleetGroupList("static_host_uuids", req.StaticHostUUIDs)
	if msg != "" {
		return store.AgentGroup{}, msg, http.StatusBadRequest
	}
	if len(tags) == 0 && len(services) == 0 && len(criticalities) == 0 && len(oses) == 0 && len(hosts) == 0 {
		return store.AgentGroup{}, "at least one selector (match_tags, match_business_services, match_criticalities, match_os or static_host_uuids) is required", http.StatusBadRequest
	}
	group := store.AgentGroup{
		GroupID:               strings.TrimSpace(req.GroupID),
		TenantID:              tenant,
		Name:                  name,
		Description:           description,
		Priority:              priority,
		Enabled:               enabled,
		ProfileID:             strings.TrimSpace(req.ProfileID),
		MatchTags:             tags,
		MatchBusinessServices: services,
		MatchCriticalities:    criticalities,
		MatchOS:               oses,
		StaticHostUUIDs:       hosts,
	}
	return group, "", 0
}

// fleetGroups handles GET/POST/DELETE /api/fleet/groups.
func (a *API) fleetGroups(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListAgentGroupsForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.AgentGroup{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		group, msg, status := fleetGroupRevisionFromRequest(r, tenant)
		if status != 0 {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
		if group.ProfileID != "" {
			profiles, err := a.store.GetConfigProfilesForTenant(r.Context(), tenant)
			if err != nil {
				writeError(w, err)
				return
			}
			found := false
			for _, p := range profiles {
				if p.ProfileID == group.ProfileID {
					found = true
					break
				}
			}
			if !found {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "profile not found in tenant"})
				return
			}
		}
		if group.GroupID != "" {
			if _, err := a.store.GetAgentGroupForTenant(r.Context(), tenant, group.GroupID); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent group not found in tenant"})
					return
				}
				writeError(w, err)
				return
			}
		}
		existing, err := a.store.ListAgentGroupsForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		for _, g := range existing {
			if g.GroupID != group.GroupID && strings.EqualFold(g.Name, group.Name) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "agent group name already exists in tenant"})
				return
			}
		}
		group.CreatedBy = auditActor(r)
		if err := a.store.CreateAgentGroupForTenant(r.Context(), tenant, &group); err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "agent group name already exists in tenant"})
				return
			}
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent group or profile not found in tenant"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: group.CreatedBy,
			Action:   "FLEET_GROUP_SAVE",
			Details: fmt.Sprintf("group_id=%s name=%s priority=%d enabled=%t profile_id=%s tags=%d services=%d criticalities=%d os=%d static_hosts=%d tenant=%s",
				group.GroupID, group.Name, group.Priority, group.Enabled, group.ProfileID,
				len(group.MatchTags), len(group.MatchBusinessServices), len(group.MatchCriticalities),
				len(group.MatchOS), len(group.StaticHostUUIDs), tenant),
		})
		writeJSON(w, http.StatusOK, group)
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		groupID := strings.TrimSpace(r.URL.Query().Get("id"))
		if groupID == "" {
			groupID = strings.TrimSpace(r.URL.Query().Get("group_id"))
		}
		if groupID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id parameter required"})
			return
		}
		deleted, err := a.store.DeleteAgentGroupForTenant(r.Context(), tenant, groupID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent group not found in tenant"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "FLEET_GROUP_DELETE",
			Details:  fmt.Sprintf("group_id=%s tenant=%s", groupID, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "group_id": groupID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

type fleetGroupMembersResponse struct {
	GroupID string                   `json:"group_id"`
	Count   int                      `json:"count"`
	Members []store.AgentGroupMember `json:"members"`
}

// fleetGroupMembers handles GET /api/fleet/groups/members?id=...
func (a *API) fleetGroupMembers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	groupID := strings.TrimSpace(r.URL.Query().Get("id"))
	if groupID == "" {
		groupID = strings.TrimSpace(r.URL.Query().Get("group_id"))
	}
	if groupID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id parameter required"})
		return
	}
	members, err := a.store.ListAgentGroupMembersForTenant(r.Context(), tenant, groupID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent group not found in tenant"})
			return
		}
		writeError(w, err)
		return
	}
	if members == nil {
		members = []store.AgentGroupMember{}
	}
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(members)))
	writeJSON(w, http.StatusOK, fleetGroupMembersResponse{GroupID: groupID, Count: len(members), Members: members})
}
