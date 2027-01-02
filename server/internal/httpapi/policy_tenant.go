package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

// policyProfileActiveVersion returns the tenant's active policy version, falling
// back to the process-wide built-in active version when no tenant binding exists.
func (a *API) policyProfileActiveVersion(ctx context.Context, tenant string) string {
	if a.store != nil {
		if st, err := a.store.GetTenantPolicyState(ctx, tenant); err == nil && st != nil && st.ActiveVersion != "" {
			return st.ActiveVersion
		}
	}
	if a.engine != nil {
		return a.engine.ProfileVersion()
	}
	return ""
}

func decodeTenantPolicyProfile(tp *store.TenantPolicyProfile) (policy.Profile, bool) {
	if tp == nil {
		return policy.Profile{}, false
	}
	var p policy.Profile
	if err := json.Unmarshal([]byte(tp.ProfileJSON), &p); err != nil || p.Version == "" {
		return policy.Profile{}, false
	}
	return p, true
}

// tenantPolicyProfile resolves a profile for a tenant: tenant override first,
// then the process-wide built-in/file profiles.
func (a *API) tenantPolicyProfile(ctx context.Context, tenant, version string) (policy.Profile, bool) {
	if version == "" {
		return policy.Profile{}, false
	}
	if a.store != nil {
		if tp, err := a.store.GetTenantPolicyProfile(ctx, tenant, version); err == nil {
			if p, ok := decodeTenantPolicyProfile(tp); ok {
				return p, true
			}
		}
	}
	if a.engine != nil {
		return a.engine.GetProfile(version)
	}
	return policy.Profile{}, false
}

func (a *API) activeProfileForTenant(ctx context.Context) policy.Profile {
	return a.activeProfileForTenantID(ctx, TenantFromContext(ctx))
}

// activeProfileForTenantID resolves the active policy profile for an explicit
// tenant identifier (used by agent-facing endpoints whose request context may
// not carry a tenant).
func (a *API) activeProfileForTenantID(ctx context.Context, tenant string) policy.Profile {
	version := a.policyProfileActiveVersion(ctx, tenant)
	if p, ok := a.tenantPolicyProfile(ctx, tenant, version); ok {
		return p
	}
	if a.engine != nil {
		return a.engine.GetActiveProfile()
	}
	return policy.NIST2026Profile()
}

func (a *API) availableProfilesForTenant(ctx context.Context, tenant string) []policy.Profile {
	merged := map[string]policy.Profile{}
	if a.engine != nil {
		for _, p := range a.engine.AvailableProfiles() {
			merged[p.Version] = p
		}
	}
	if a.store != nil {
		if list, err := a.store.ListTenantPolicyProfiles(ctx, tenant); err == nil {
			for i := range list {
				if p, ok := decodeTenantPolicyProfile(&list[i]); ok {
					merged[p.Version] = p
				}
			}
		}
	}
	out := make([]policy.Profile, 0, len(merged))
	for _, p := range merged {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out
}

func saveTenantPolicyProfile(ctx context.Context, st store.Store, tenant string, p policy.Profile, actor string) error {
	return saveTenantPolicyProfileAction(ctx, st, tenant, p, actor, "update")
}

func saveTenantPolicyProfileAction(ctx context.Context, st store.Store, tenant string, p policy.Profile, actor, action string) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return st.SaveTenantPolicyProfileRevision(ctx, tenant, p.Version, string(data), actor, action)
}

func auditActor(r *http.Request) string {
	if actor, _ := r.Context().Value(UserContextKey).(string); strings.TrimSpace(actor) != "" {
		return actor
	}
	return "operator"
}
