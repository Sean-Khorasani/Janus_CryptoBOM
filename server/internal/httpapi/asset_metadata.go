package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

var (
	validAssetCriticality = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
	validAssetLifecycle   = map[string]bool{"active": true, "quarantined": true, "decommissioned": true}
)

func canWriteAssetMetadata(r *http.Request) bool {
	role, _ := r.Context().Value(RoleContextKey).(string)
	return role == "operator" || role == "admin"
}

func normalizeAssetTags(raw []string) ([]string, string) {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		t := strings.TrimSpace(item)
		if t == "" {
			continue
		}
		if len(t) > 64 {
			return nil, "each tag must be at most 64 characters"
		}
		key := strings.ToLower(t)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
		if len(out) > 32 {
			return nil, "at most 32 tags are allowed"
		}
	}
	sort.Strings(out)
	return out, ""
}

func (a *API) assetTenantCheck(w http.ResponseWriter, r *http.Request, hostUUID string) (string, bool) {
	tenant := TenantFromContext(r.Context())
	assetTenant, err := a.store.AssetTenant(r.Context(), hostUUID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
			return "", false
		}
		writeError(w, err)
		return "", false
	}
	if assetTenant == "" || assetTenant != tenant {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
		return "", false
	}
	return tenant, true
}

func assetMetadataMatches(m store.AssetMetadata, q url.Values) bool {
	if v := strings.ToLower(strings.TrimSpace(q.Get("lifecycle_status"))); v != "" && strings.ToLower(m.LifecycleStatus) != v {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(q.Get("criticality"))); v != "" && strings.ToLower(m.Criticality) != v {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(q.Get("owner"))); v != "" && !strings.Contains(strings.ToLower(m.Owner), v) {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(q.Get("business_service"))); v != "" && !strings.Contains(strings.ToLower(m.BusinessService), v) {
		return false
	}
	if tag := strings.ToLower(strings.TrimSpace(q.Get("tag"))); tag != "" {
		found := false
		for _, t := range m.Tags {
			if strings.ToLower(t) == tag {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if term := strings.ToLower(strings.TrimSpace(q.Get("q"))); term != "" {
		hay := strings.ToLower(m.HostUUID + " " + m.Hostname + " " + m.Owner + " " + m.BusinessService + " " + strings.Join(m.Tags, " "))
		if !strings.Contains(hay, term) {
			return false
		}
	}
	return true
}

// assetMetadataList handles GET /api/assets/metadata (tenant-scoped list with
// optional lifecycle_status, criticality, owner, business_service, tag and q
// filters).
func (a *API) assetMetadataList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	list, err := a.store.ListAssetMetadataForTenant(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]store.AssetMetadata, 0, len(list))
	for _, m := range list {
		if assetMetadataMatches(m, r.URL.Query()) {
			out = append(out, m)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// assetMetadataItem handles GET/PUT/DELETE /api/assets/metadata/{host_uuid}.
func (a *API) assetMetadataItem(w http.ResponseWriter, r *http.Request) {
	hostUUID, err := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/api/assets/metadata/"))
	if err != nil || hostUUID == "" || strings.Contains(hostUUID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
		return
	}
	tenant, ok := a.assetTenantCheck(w, r, hostUUID)
	if !ok {
		return
	}
	ctx := r.Context()
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		m, err := a.store.GetAssetMetadata(ctx, hostUUID)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, m)
	case http.MethodPut:
		if !canWriteAssetMetadata(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "changing asset metadata requires operator or admin role"})
			return
		}
		current, err := a.store.GetAssetMetadata(ctx, hostUUID)
		if err != nil {
			writeError(w, err)
			return
		}
		var in struct {
			Owner              *string   `json:"owner"`
			BusinessService    *string   `json:"business_service"`
			Criticality        *string   `json:"criticality"`
			Tags               *[]string `json:"tags"`
			LifecycleStatus    *string   `json:"lifecycle_status"`
			DecommissionReason *string   `json:"decommission_reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if in.Owner != nil {
			v := strings.TrimSpace(*in.Owner)
			if len(v) > 128 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "owner must be at most 128 characters"})
				return
			}
			current.Owner = v
		}
		if in.BusinessService != nil {
			v := strings.TrimSpace(*in.BusinessService)
			if len(v) > 128 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "business_service must be at most 128 characters"})
				return
			}
			current.BusinessService = v
		}
		if in.Criticality != nil {
			v := strings.ToLower(strings.TrimSpace(*in.Criticality))
			if !validAssetCriticality[v] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "criticality must be low, medium, high or critical"})
				return
			}
			current.Criticality = v
		}
		if in.Tags != nil {
			tags, msg := normalizeAssetTags(*in.Tags)
			if msg != "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			current.Tags = tags
		}
		prevLifecycle := current.LifecycleStatus
		if in.LifecycleStatus != nil {
			v := strings.ToLower(strings.TrimSpace(*in.LifecycleStatus))
			if !validAssetLifecycle[v] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "lifecycle_status must be active, quarantined or decommissioned"})
				return
			}
			current.LifecycleStatus = v
		}
		if in.DecommissionReason != nil {
			v := strings.TrimSpace(*in.DecommissionReason)
			if len(v) > 256 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "decommission_reason must be at most 256 characters"})
				return
			}
			current.DecommissionReason = v
		}
		if current.LifecycleStatus != "decommissioned" {
			current.DecommissionReason = ""
		}
		current.HostUUID = hostUUID
		if err := a.store.UpsertAssetMetadata(ctx, current, actor); err != nil {
			writeError(w, err)
			return
		}
		current.UpdatedBy = actor
		action := "ASSET_METADATA_UPDATE"
		if current.LifecycleStatus == "decommissioned" && prevLifecycle != "decommissioned" {
			action = "ASSET_DECOMMISSION"
		} else if prevLifecycle == "decommissioned" && current.LifecycleStatus != "decommissioned" {
			action = "ASSET_RECOMMISSION"
		}
		details := "host_uuid=" + hostUUID + " tenant=" + tenant + " lifecycle=" + current.LifecycleStatus +
			" criticality=" + current.Criticality + " tags=" + intStr(int64(len(current.Tags)))
		if current.DecommissionReason != "" {
			details += " reason=" + current.DecommissionReason
		}
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: action, Details: details})
		writeJSON(w, http.StatusOK, current)
	case http.MethodDelete:
		if !canWriteAssetMetadata(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "deleting asset metadata requires operator or admin role"})
			return
		}
		deleted, err := a.store.DeleteAssetMetadata(ctx, hostUUID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset metadata not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "ASSET_METADATA_DELETE",
			Details:  fmt.Sprintf("host_uuid=%s tenant=%s", hostUUID, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "host_uuid": hostUUID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
