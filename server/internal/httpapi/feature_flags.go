package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type featureFlagDefinition struct {
	Key         string `json:"key"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

var knownFeatureFlags = []featureFlagDefinition{
	{Key: "llm_analysis", Title: "LLM analysis", Description: "AI-assisted finding analysis, remediation suggestions and the LLM proxy."},
	{Key: "scheduled_reports", Title: "Scheduled reports", Description: "Create, update and run scheduled webhook report deliveries."},
	{Key: "async_exports", Title: "Async exports", Description: "Queue new asynchronous export jobs through /api/exports."},
	{Key: "scim_provisioning", Title: "SCIM provisioning", Description: "SCIM 2.0 user and group provisioning API under /scim/v2."},
}

var knownFeatureFlagKeys = func() map[string]bool {
	out := make(map[string]bool, len(knownFeatureFlags))
	for _, f := range knownFeatureFlags {
		out[f.Key] = true
	}
	return out
}()

// tenantFeatureFlagsStore is an optional store capability implemented by the
// PostgreSQL store; narrow test doubles without it fall back to defaults.
type tenantFeatureFlagsStore interface {
	GetTenantFeatureFlags(ctx context.Context, tenantID string) (*store.TenantFeatureFlags, error)
	SetTenantFeatureFlags(ctx context.Context, tenantID string, flags map[string]bool, updatedBy string) (*store.TenantFeatureFlags, error)
}

type tenantFeatureFlagsResponse struct {
	TenantID  string                  `json:"tenant_id"`
	Flags     map[string]bool         `json:"flags"`
	Available []featureFlagDefinition `json:"available"`
	UpdatedBy string                  `json:"updated_by,omitempty"`
	UpdatedAt *time.Time              `json:"updated_at,omitempty"`
}

func effectiveFeatureFlags(stored map[string]bool) map[string]bool {
	out := make(map[string]bool, len(knownFeatureFlags))
	for _, def := range knownFeatureFlags {
		out[def.Key] = true
		if v, ok := stored[def.Key]; ok {
			out[def.Key] = v
		}
	}
	return out
}

func featureFlagsResponse(tenantID string, record *store.TenantFeatureFlags) tenantFeatureFlagsResponse {
	if tenantID == "" {
		tenantID = "default"
	}
	resp := tenantFeatureFlagsResponse{
		TenantID:  tenantID,
		Flags:     effectiveFeatureFlags(nil),
		Available: knownFeatureFlags,
	}
	if record != nil {
		resp.Flags = effectiveFeatureFlags(record.Flags)
		resp.UpdatedBy = record.UpdatedBy
		if !record.UpdatedAt.IsZero() {
			t := record.UpdatedAt
			resp.UpdatedAt = &t
		}
	}
	return resp
}

// tenantFeatureEnabled reports whether a tenant-scoped feature flag is enabled.
// Unknown flags and stores without feature-flag support default to enabled so
// self-hosted and legacy deployments keep existing behavior.
func (a *API) tenantFeatureEnabled(ctx context.Context, flag string) bool {
	st, ok := a.store.(tenantFeatureFlagsStore)
	if !ok {
		return true
	}
	record, err := st.GetTenantFeatureFlags(ctx, TenantFromContext(ctx))
	if err != nil || record == nil {
		return true
	}
	if v, exists := record.Flags[flag]; exists {
		return v
	}
	return true
}

func (a *API) rejectDisabledFeature(w http.ResponseWriter, r *http.Request, flag string) bool {
	if a.tenantFeatureEnabled(r.Context(), flag) {
		return false
	}
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error":   "feature \"" + flag + "\" is disabled for this tenant",
		"code":    "feature_disabled",
		"feature": flag,
	})
	return true
}

// tenantFeatureFlags handles GET/PUT /api/tenant/feature-flags for admins.
func (a *API) tenantFeatureFlags(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	st, ok := a.store.(tenantFeatureFlagsStore)
	switch r.Method {
	case http.MethodGet:
		if !ok {
			writeJSON(w, http.StatusOK, featureFlagsResponse(tenant, nil))
			return
		}
		record, err := st.GetTenantFeatureFlags(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, featureFlagsResponse(tenant, record))
	case http.MethodPut:
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "feature flags are not supported by this store"})
			return
		}
		var req struct {
			Flags map[string]bool `json:"flags"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil || req.Flags == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: expected {\"flags\": {<name>: <bool>}}"})
			return
		}
		for key := range req.Flags {
			if !knownFeatureFlagKeys[key] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown feature flag: " + key})
				return
			}
		}
		existing, err := st.GetTenantFeatureFlags(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		merged := map[string]bool{}
		if existing != nil {
			for key, val := range existing.Flags {
				if knownFeatureFlagKeys[key] {
					merged[key] = val
				}
			}
		}
		for key, val := range req.Flags {
			merged[key] = val
		}
		actor := auditActor(r)
		saved, err := st.SetTenantFeatureFlags(r.Context(), tenant, merged, actor)
		if err != nil {
			writeError(w, err)
			return
		}
		keys := make([]string, 0, len(merged))
		for key := range merged {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			if merged[key] {
				parts = append(parts, key+"=true")
			} else {
				parts = append(parts, key+"=false")
			}
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "TENANT_FEATURE_FLAGS_UPDATE",
			Details:  "tenant=" + tenant + " overrides=" + strings.Join(parts, ","),
		})
		writeJSON(w, http.StatusOK, featureFlagsResponse(tenant, saved))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
