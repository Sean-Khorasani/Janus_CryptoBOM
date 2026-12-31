package grpcserver

import (
	"context"
	"encoding/json"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
)

func (s *Server) tenantPolicyProfile(ctx context.Context, tenant, version string) (policy.Profile, bool) {
	if s.store != nil && tenant != "" && version != "" {
		if tp, err := s.store.GetTenantPolicyProfile(ctx, tenant, version); err == nil && tp != nil {
			var p policy.Profile
			if json.Unmarshal([]byte(tp.ProfileJSON), &p) == nil && p.Version != "" {
				return p, true
			}
		}
	}
	return policy.Profile{}, false
}

func (s *Server) activePolicyVersionForTenant(ctx context.Context, tenant string) string {
	if s.store != nil && tenant != "" {
		if st, err := s.store.GetTenantPolicyState(ctx, tenant); err == nil && st != nil && st.ActiveVersion != "" {
			return st.ActiveVersion
		}
	}
	if s.policy != nil {
		return s.policy.ProfileVersion()
	}
	return policy.NIST2026Profile().Version
}

func (s *Server) activeProfileForTenant(ctx context.Context, tenant string) policy.Profile {
	version := s.activePolicyVersionForTenant(ctx, tenant)
	if prof, ok := s.tenantPolicyProfile(ctx, tenant, version); ok {
		return prof
	}
	if s.policy != nil {
		if prof, ok := s.policy.GetProfile(version); ok {
			return prof
		}
		return s.policy.GetActiveProfile()
	}
	return policy.NIST2026Profile()
}

// assessForTenant evaluates telemetry using the tenant's active profile, a
// tenant-local override when present, or the per-agent configured policy version.
func (s *Server) assessForTenant(ctx context.Context, payload *pb.CbomTelemetryPayload, tenant string) {
	if s.policy == nil {
		return
	}
	version := ""
	if s.store != nil {
		if cfg, err := s.store.GetAgentScanConfig(ctx, payload.HostUuid); err == nil && cfg != nil && cfg.PolicyVersion != "" {
			version = cfg.PolicyVersion
		}
	}
	if version == "" {
		version = s.activePolicyVersionForTenant(ctx, tenant)
	}
	if prof, ok := s.tenantPolicyProfile(ctx, tenant, version); ok {
		s.policy.AssessWithProfile(payload, prof)
		return
	}
	if version != "" {
		s.policy.AssessWithVersion(payload, version)
		return
	}
	s.policy.Assess(payload)
}
