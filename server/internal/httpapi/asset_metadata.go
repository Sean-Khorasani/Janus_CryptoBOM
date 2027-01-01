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
	return canWriteRequest(r)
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

// assetMetadataInput is the partial-update payload shared by PUT metadata and
// registry import entries. Nil fields leave the current value unchanged.
type assetMetadataInput struct {
	Owner              *string   `json:"owner"`
	BusinessService    *string   `json:"business_service"`
	Criticality        *string   `json:"criticality"`
	Tags               *[]string `json:"tags"`
	LifecycleStatus    *string   `json:"lifecycle_status"`
	DecommissionReason *string   `json:"decommission_reason"`
	DepartmentID       *string   `json:"department_id"`
}

func applyAssetMetadataInput(current *store.AssetMetadata, in assetMetadataInput) {
	if in.Owner != nil {
		current.Owner = *in.Owner
	}
	if in.BusinessService != nil {
		current.BusinessService = *in.BusinessService
	}
	if in.Criticality != nil {
		current.Criticality = *in.Criticality
	}
	if in.Tags != nil {
		current.Tags = *in.Tags
	}
	if in.LifecycleStatus != nil {
		current.LifecycleStatus = *in.LifecycleStatus
	}
	if in.DecommissionReason != nil {
		current.DecommissionReason = *in.DecommissionReason
	}
	if in.DepartmentID != nil {
		current.DepartmentID = *in.DepartmentID
	}
}

// normalizeAssetMetadata trims/normalizes all metadata fields in place and
// returns a validation message when any field is invalid.
func normalizeAssetMetadata(m *store.AssetMetadata) string {
	m.Owner = strings.TrimSpace(m.Owner)
	if len(m.Owner) > 128 {
		return "owner must be at most 128 characters"
	}
	m.BusinessService = strings.TrimSpace(m.BusinessService)
	if len(m.BusinessService) > 128 {
		return "business_service must be at most 128 characters"
	}
	m.Criticality = strings.ToLower(strings.TrimSpace(m.Criticality))
	if !validAssetCriticality[m.Criticality] {
		return "criticality must be low, medium, high or critical"
	}
	tags, msg := normalizeAssetTags(m.Tags)
	if msg != "" {
		return msg
	}
	m.Tags = tags
	m.LifecycleStatus = strings.ToLower(strings.TrimSpace(m.LifecycleStatus))
	if !validAssetLifecycle[m.LifecycleStatus] {
		return "lifecycle_status must be active, quarantined or decommissioned"
	}
	m.DecommissionReason = strings.TrimSpace(m.DecommissionReason)
	if len(m.DecommissionReason) > 256 {
		return "decommission_reason must be at most 256 characters"
	}
	if m.LifecycleStatus != "decommissioned" {
		m.DecommissionReason = ""
	}
	m.DepartmentID = strings.TrimSpace(m.DepartmentID)
	if len(m.DepartmentID) > 128 {
		return "department_id must be at most 128 characters"
	}
	return ""
}

func (a *API) validateAssetDepartment(r *http.Request, tenant, departmentID string) (int, string) {
	if departmentID == "" {
		return 0, ""
	}
	if _, err := a.store.GetDepartment(r.Context(), tenant, departmentID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return http.StatusBadRequest, "unknown department_id for tenant"
		}
		return http.StatusInternalServerError, "failed to validate department_id"
	}
	return 0, ""
}

func (a *API) auditAssetMetadataChange(r *http.Request, actor, tenant, hostUUID, prevLifecycle string, current *store.AssetMetadata, source string) {
	action := "ASSET_METADATA_UPDATE"
	if current.LifecycleStatus == "decommissioned" && prevLifecycle != "decommissioned" {
		action = "ASSET_DECOMMISSION"
	} else if prevLifecycle == "decommissioned" && current.LifecycleStatus != "decommissioned" {
		action = "ASSET_RECOMMISSION"
	}
	details := "host_uuid=" + hostUUID + " tenant=" + tenant + " lifecycle=" + current.LifecycleStatus +
		" criticality=" + current.Criticality + " tags=" + intStr(int64(len(current.Tags)))
	if source != "" {
		details = "source=" + source + " " + details
	}
	if current.DecommissionReason != "" {
		details += " reason=" + current.DecommissionReason
	}
	a.insertAudit(r, &store.AuditLog{Username: actor, Action: action, Details: details})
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
	if v := strings.TrimSpace(q.Get("department_id")); v != "" {
		if strings.EqualFold(v, "unassigned") || strings.EqualFold(v, "none") {
			if m.DepartmentID != "" {
				return false
			}
		} else if m.DepartmentID != v {
			return false
		}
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
	scope, err := a.departmentScopeSet(r)
	if err != nil {
		writeError(w, err)
		return
	}
	list, err := a.store.ListAssetMetadataForTenant(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]store.AssetMetadata, 0, len(list))
	for _, m := range list {
		if scope != nil && !scope[m.DepartmentID] {
			continue
		}
		if assetMetadataMatches(m, r.URL.Query()) {
			out = append(out, m)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// assetMetadataHistory handles GET /api/assets/metadata/{host_uuid}/history:
// the most recent metadata snapshots for a caller-tenant asset.
func (a *API) assetMetadataHistory(w http.ResponseWriter, r *http.Request, hostUUID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, ok := a.assetTenantCheck(w, r, hostUUID); !ok {
		return
	}
	if _, ok := a.loadAssetMetadataInScope(w, r, hostUUID); !ok {
		return
	}
	history, err := a.store.ListAssetMetadataHistory(r.Context(), hostUUID)
	if err != nil {
		writeError(w, err)
		return
	}
	if history == nil {
		history = []store.AssetMetadataHistory{}
	}
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(history)))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, history)
}

// assetMetadataItem handles GET/PUT/DELETE /api/assets/metadata/{host_uuid}.
func (a *API) assetMetadataItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/assets/metadata/")
	if rawHost, ok := strings.CutSuffix(rest, "/history"); ok {
		hostUUID, err := url.PathUnescape(rawHost)
		if err != nil || hostUUID == "" || strings.Contains(hostUUID, "/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
			return
		}
		a.assetMetadataHistory(w, r, hostUUID)
		return
	}
	hostUUID, err := url.PathUnescape(rest)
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
		m, ok := a.loadAssetMetadataInScope(w, r, hostUUID)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, m)
	case http.MethodPut:
		if !canWriteAssetMetadata(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "changing asset metadata requires operator or admin role"})
			return
		}
		scope, err := a.departmentScopeSet(r)
		if err != nil {
			writeError(w, err)
			return
		}
		current, err := a.store.GetAssetMetadata(ctx, hostUUID)
		if err != nil {
			writeError(w, err)
			return
		}
		if scope != nil && !scope[current.DepartmentID] {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
			return
		}
		var in assetMetadataInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		prevLifecycle := current.LifecycleStatus
		applyAssetMetadataInput(current, in)
		if msg := normalizeAssetMetadata(current); msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		if scope != nil && !scope[current.DepartmentID] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "department_id is outside permission group scope"})
			return
		}
		if status, problem := a.validateAssetDepartment(r, tenant, current.DepartmentID); problem != "" {
			writeJSON(w, status, map[string]string{"error": problem})
			return
		}
		current.HostUUID = hostUUID
		if err := a.store.UpsertAssetMetadata(ctx, current, actor); err != nil {
			writeError(w, err)
			return
		}
		current.UpdatedBy = actor
		a.auditAssetMetadataChange(r, actor, tenant, hostUUID, prevLifecycle, current, "")
		writeJSON(w, http.StatusOK, current)
	case http.MethodDelete:
		if !canWriteAssetMetadata(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "deleting asset metadata requires operator or admin role"})
			return
		}
		if _, ok := a.loadAssetMetadataInScope(w, r, hostUUID); !ok {
			return
		}
		deleted, err := a.store.DeleteAssetMetadata(ctx, hostUUID, actor)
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
