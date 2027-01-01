package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type assetRegistryImportItem struct {
	HostUUID           string    `json:"host_uuid"`
	Owner              *string   `json:"owner"`
	BusinessService    *string   `json:"business_service"`
	Criticality        *string   `json:"criticality"`
	Tags               *[]string `json:"tags"`
	LifecycleStatus    *string   `json:"lifecycle_status"`
	DecommissionReason *string   `json:"decommission_reason"`
	DepartmentID       *string   `json:"department_id"`
}

func (it assetRegistryImportItem) input() assetMetadataInput {
	return assetMetadataInput{
		Owner:              it.Owner,
		BusinessService:    it.BusinessService,
		Criticality:        it.Criticality,
		Tags:               it.Tags,
		LifecycleStatus:    it.LifecycleStatus,
		DecommissionReason: it.DecommissionReason,
		DepartmentID:       it.DepartmentID,
	}
}

type registryImportError struct {
	Index    int    `json:"index"`
	HostUUID string `json:"host_uuid,omitempty"`
	Error    string `json:"error"`
}

type registryImportResult struct {
	Index    int    `json:"index"`
	HostUUID string `json:"host_uuid"`
	Changed  bool   `json:"changed"`
}

func registryMetadataEqual(a, b *store.AssetMetadata) bool {
	return a.Owner == b.Owner &&
		a.BusinessService == b.BusinessService &&
		a.Criticality == b.Criticality &&
		a.LifecycleStatus == b.LifecycleStatus &&
		a.DecommissionReason == b.DecommissionReason &&
		a.DepartmentID == b.DepartmentID &&
		slices.Equal(a.Tags, b.Tags)
}

// assetRegistryExport handles GET /api/assets/registry/export: a tenant-scoped
// JSON export of all assets (host identity + lifecycle metadata) suitable for
// editing and re-importing with POST /api/assets/registry/import.
func (a *API) assetRegistryExport(w http.ResponseWriter, r *http.Request) {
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
	entries, err := a.store.ListRegistryAssetsForTenant(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	if scope != nil {
		filtered := make([]store.AssetRegistryEntry, 0, len(entries))
		for _, entry := range entries {
			if scope[entry.DepartmentID] {
				filtered = append(filtered, entry)
			}
		}
		entries = filtered
	}
	if entries == nil {
		entries = []store.AssetRegistryEntry{}
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r),
		Action:   "ASSET_REGISTRY_EXPORT",
		Details:  fmt.Sprintf("tenant=%s count=%d", tenant, len(entries)),
	})
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(entries)))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, entries)
}

// assetRegistryImport handles POST /api/assets/registry/import: batch partial
// metadata updates keyed by host_uuid (existing assets in the caller's tenant
// only). Validation is all-or-nothing; dry_run validates and reports changes
// without writing.
func (a *API) assetRegistryImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !canWriteAssetMetadata(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "importing asset registry requires operator or admin role"})
		return
	}
	var body struct {
		DryRun bool                      `json:"dry_run"`
		Assets []assetRegistryImportItem `json:"assets"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if len(body.Assets) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "assets must contain at least one entry"})
		return
	}
	if len(body.Assets) > 1000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at most 1000 entries are allowed per import"})
		return
	}
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	scope, err := a.departmentScopeSet(r)
	if err != nil {
		writeError(w, err)
		return
	}
	importErrs := []registryImportError{}
	seen := map[string]bool{}
	type plannedChange struct {
		index     int
		hostUUID  string
		prevState string
		candidate store.AssetMetadata
		changed   bool
	}
	plans := make([]plannedChange, 0, len(body.Assets))
	for i, item := range body.Assets {
		hostUUID := strings.TrimSpace(item.HostUUID)
		if hostUUID == "" {
			importErrs = append(importErrs, registryImportError{Index: i, Error: "host_uuid is required"})
			continue
		}
		if seen[hostUUID] {
			importErrs = append(importErrs, registryImportError{Index: i, HostUUID: hostUUID, Error: "duplicate host_uuid in import"})
			continue
		}
		seen[hostUUID] = true
		assetTenant, err := a.store.AssetTenant(ctx, hostUUID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				importErrs = append(importErrs, registryImportError{Index: i, HostUUID: hostUUID, Error: "asset not found in caller tenant"})
				continue
			}
			writeError(w, err)
			return
		}
		if assetTenant == "" || assetTenant != tenant {
			importErrs = append(importErrs, registryImportError{Index: i, HostUUID: hostUUID, Error: "asset not found in caller tenant"})
			continue
		}
		current, err := a.store.GetAssetMetadata(ctx, hostUUID)
		if err != nil {
			writeError(w, err)
			return
		}
		if scope != nil && !scope[current.DepartmentID] {
			importErrs = append(importErrs, registryImportError{Index: i, HostUUID: hostUUID, Error: "asset outside permission group department scope"})
			continue
		}
		candidate := *current
		candidate.Tags = append([]string(nil), current.Tags...)
		candidate.HostUUID = hostUUID
		prevLifecycle := current.LifecycleStatus
		applyAssetMetadataInput(&candidate, item.input())
		if msg := normalizeAssetMetadata(&candidate); msg != "" {
			importErrs = append(importErrs, registryImportError{Index: i, HostUUID: hostUUID, Error: msg})
			continue
		}
		if scope != nil && !scope[candidate.DepartmentID] {
			importErrs = append(importErrs, registryImportError{Index: i, HostUUID: hostUUID, Error: "department_id is outside permission group scope"})
			continue
		}
		if candidate.DepartmentID != "" {
			if _, err := a.store.GetDepartment(ctx, tenant, candidate.DepartmentID); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					importErrs = append(importErrs, registryImportError{Index: i, HostUUID: hostUUID, Error: "unknown department_id for tenant"})
					continue
				}
				writeError(w, err)
				return
			}
		}
		plans = append(plans, plannedChange{
			index: i, hostUUID: hostUUID, prevState: prevLifecycle, candidate: candidate,
			changed: !registryMetadataEqual(current, &candidate),
		})
	}
	if len(importErrs) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  "import validation failed",
			"errors": importErrs,
		})
		return
	}
	results := make([]registryImportResult, 0, len(plans))
	changed, applied, unchanged := 0, 0, 0
	for i := range plans {
		p := &plans[i]
		results = append(results, registryImportResult{Index: p.index, HostUUID: p.hostUUID, Changed: p.changed})
		if !p.changed {
			unchanged++
			continue
		}
		changed++
		if body.DryRun {
			continue
		}
		if err := a.store.UpsertAssetMetadata(ctx, &p.candidate, actor); err != nil {
			writeError(w, err)
			return
		}
		p.candidate.UpdatedBy = actor
		a.auditAssetMetadataChange(r, actor, tenant, p.hostUUID, p.prevState, &p.candidate, "registry_import")
		applied++
	}
	if !body.DryRun {
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "ASSET_REGISTRY_IMPORT",
			Details: fmt.Sprintf("tenant=%s total=%d changed=%d unchanged=%d applied=%d",
				tenant, len(plans), changed, unchanged, applied),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dry_run":   body.DryRun,
		"total":     len(plans),
		"changed":   changed,
		"applied":   applied,
		"unchanged": unchanged,
		"items":     results,
	})
}
