package grpcserver

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

type policyTenantTestStore struct {
	store.Store
	states   map[string]string
	profiles map[string]map[string]string
}

func (s *policyTenantTestStore) GetAgentScanConfig(context.Context, string) (*store.AgentScanConfig, error) {
	return nil, pgx.ErrNoRows
}

func (s *policyTenantTestStore) GetTenantPolicyState(_ context.Context, tenantID string) (*store.TenantPolicyState, error) {
	v, ok := s.states[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return &store.TenantPolicyState{TenantID: tenantID, ActiveVersion: v}, nil
}

func (s *policyTenantTestStore) GetTenantPolicyProfile(_ context.Context, tenantID, version string) (*store.TenantPolicyProfile, error) {
	raw, ok := s.profiles[tenantID][version]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return &store.TenantPolicyProfile{TenantID: tenantID, Version: version, ProfileJSON: raw}, nil
}

func TestTenantPolicyResolution(t *testing.T) {
	engine := policy.NewEngine(policy.NIST2026Profile())
	st := &policyTenantTestStore{
		states: map[string]string{"tenant-a": "tenant-a-custom"},
		profiles: map[string]map[string]string{
			"tenant-a": {
				"tenant-a-custom": `{"version":"tenant-a-custom","preferred_kem":"ML-KEM-1024","preferred_signature":"ML-DSA-87","minimum_confidence":0.8}`,
			},
		},
	}
	s := &Server{store: st, policy: engine}
	ctx := context.Background()

	if got := s.activePolicyVersionForTenant(ctx, "tenant-a"); got != "tenant-a-custom" {
		t.Fatalf("tenant-a active version = %q", got)
	}
	if got := s.activePolicyVersionForTenant(ctx, "tenant-b"); got != policy.NIST2026Profile().Version {
		t.Fatalf("tenant-b fallback version = %q", got)
	}
	profA := s.activeProfileForTenant(ctx, "tenant-a")
	if profA.Version != "tenant-a-custom" || profA.PreferredKEM != "ML-KEM-1024" || profA.MinimumConfidence != 0.8 {
		t.Fatalf("tenant-a profile = %+v", profA)
	}
	profB := s.activeProfileForTenant(ctx, "tenant-b")
	if profB.Version != policy.NIST2026Profile().Version || profB.PreferredKEM == "ML-KEM-1024" {
		t.Fatalf("tenant-b must not inherit tenant-a profile: %+v", profB)
	}
	// Direct profile lookup is also tenant-scoped.
	if _, ok := s.tenantPolicyProfile(ctx, "tenant-b", "tenant-a-custom"); ok {
		t.Fatal("tenant-b resolved tenant-a profile")
	}
	if _, ok := s.tenantPolicyProfile(ctx, "tenant-a", "tenant-a-custom"); !ok {
		t.Fatal("tenant-a profile did not resolve")
	}
}
