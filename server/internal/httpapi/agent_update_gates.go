package httpapi

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type updateRingState struct {
	Name                  string  `json:"name"`
	Index                 int     `json:"index"`
	Members               int     `json:"members"`
	Upgraded              int     `json:"upgraded"`
	CoveragePercent       float64 `json:"coverage_percent"`
	CommandTotal          int     `json:"command_total"`
	CommandFailed         int     `json:"command_failed"`
	CommandFailurePercent float64 `json:"command_failure_percent"`
	Ready                 bool    `json:"ready"`
	Reason                string  `json:"reason,omitempty"`
}

type updatePromotionGateStatus struct {
	Enabled                  bool              `json:"enabled"`
	MinCoveragePercent       int               `json:"min_coverage_percent"`
	MaxCommandFailurePercent int               `json:"max_command_failure_percent"`
	BlockedRing              string            `json:"blocked_ring,omitempty"`
	Rings                    []updateRingState `json:"rings"`
}

// policyPromotionGateEnabled reports whether additional rollout rings are
// gated on observed version coverage/command health of earlier rings. A
// promotion_min_coverage_percent of 0 disables the gate.
func policyPromotionGateEnabled(pol *store.AgentUpdatePolicy) bool {
	return pol != nil && len(pol.RolloutRings) > 0 && pol.PromotionMinCoveragePercent > 0
}

// agentUpdateMatchingRingIndex returns the index of the first rollout ring that
// matches hostGroupIDs (a catch-all ring with no target groups matches every
// host), or -1 when no ring matches.
func agentUpdateMatchingRingIndex(pol *store.AgentUpdatePolicy, hostGroupIDs []string) int {
	if pol == nil {
		return -1
	}
	have := make(map[string]bool, len(hostGroupIDs))
	for _, id := range hostGroupIDs {
		have[id] = true
	}
	for i := range pol.RolloutRings {
		ring := &pol.RolloutRings[i]
		if len(ring.TargetGroupIDs) == 0 {
			return i
		}
		for _, want := range ring.TargetGroupIDs {
			if have[want] {
				return i
			}
		}
	}
	return -1
}

// ringPromotionAllows reports whether every ring before ringIndex is ready, so
// hosts in ringIndex may be offered the update. Ring 0 is never gated.
func ringPromotionAllows(status *updatePromotionGateStatus, ringIndex int) bool {
	if status == nil || ringIndex <= 0 {
		return true
	}
	if ringIndex > len(status.Rings) {
		return false
	}
	for i := 0; i < ringIndex; i++ {
		if !status.Rings[i].Ready {
			return false
		}
	}
	return true
}

// promotionBlockingRing returns the first earlier ring that blocks promotion
// to ringIndex, or an empty string when the gate allows it.
func promotionBlockingRing(status *updatePromotionGateStatus, ringIndex int) string {
	if status == nil || ringIndex <= 0 {
		return ""
	}
	for i := 0; i < ringIndex && i < len(status.Rings); i++ {
		if !status.Rings[i].Ready {
			return status.Rings[i].Name
		}
	}
	return ""
}

func roundPromotionPercent(numerator, denominator int) float64 {
	if denominator <= 0 {
		return 0
	}
	return math.Round(float64(numerator)*10000/float64(denominator)) / 100
}

// evaluateUpdateRingPromotion computes per-ring rollout progress from tenant
// agent health snapshots (24h command outcomes + reported agent versions) and
// enabled group membership. Earlier rings are ready when their member coverage
// (agents reporting recommendedVersion) meets promotion_min_coverage_percent and
// their agent command failure rate does not exceed
// promotion_max_command_failure_percent.
func (a *API) evaluateUpdateRingPromotion(ctx context.Context, pol *store.AgentUpdatePolicy, recommendedVersion string, now time.Time) (*updatePromotionGateStatus, error) {
	tenant := pol.TenantID
	if tenant == "" {
		tenant = "default"
	}
	health, err := a.store.ListAgentHealthForTenant(ctx, tenant, now.Add(-24*time.Hour))
	if err != nil {
		return nil, err
	}
	groups, err := a.store.ListAgentGroupsForTenant(ctx, tenant)
	if err != nil {
		return nil, err
	}
	enabledGroups := make(map[string]bool, len(groups))
	for _, group := range groups {
		if group.Enabled {
			enabledGroups[group.GroupID] = true
		}
	}
	groupHosts := map[string][]string{}
	queried := map[string]bool{}
	for _, ring := range pol.RolloutRings {
		for _, groupID := range ring.TargetGroupIDs {
			if !enabledGroups[groupID] || queried[groupID] {
				continue
			}
			queried[groupID] = true
			members, merr := a.store.ListAgentGroupMembersForTenant(ctx, tenant, groupID)
			if merr != nil {
				return nil, merr
			}
			for _, member := range members {
				groupHosts[member.HostUUID] = append(groupHosts[member.HostUUID], groupID)
			}
		}
	}
	states := make([]updateRingState, len(pol.RolloutRings))
	for i := range pol.RolloutRings {
		states[i] = updateRingState{Name: pol.RolloutRings[i].Name, Index: i}
	}
	wantVersion := strings.TrimSpace(recommendedVersion)
	for _, snap := range health {
		idx := agentUpdateMatchingRingIndex(pol, groupHosts[snap.HostUUID])
		if idx < 0 {
			continue
		}
		state := &states[idx]
		state.Members++
		if wantVersion != "" && strings.TrimSpace(snap.AgentVersion) == wantVersion {
			state.Upgraded++
		}
		state.CommandTotal += snap.CommandTotal
		state.CommandFailed += snap.CommandFailed
	}
	maxFailure := pol.PromotionMaxCommandFailurePercent
	if maxFailure < 0 || maxFailure > 100 {
		maxFailure = 100
	}
	minCoverage := pol.PromotionMinCoveragePercent
	for i := range states {
		state := &states[i]
		state.CoveragePercent = roundPromotionPercent(state.Upgraded, state.Members)
		state.CommandFailurePercent = roundPromotionPercent(state.CommandFailed, state.CommandTotal)
		reasons := []string{}
		if state.Members > 0 && state.Upgraded*100 < minCoverage*state.Members {
			reasons = append(reasons, fmt.Sprintf("coverage %.2f%% below required %d%% (%d/%d agents upgraded)",
				state.CoveragePercent, minCoverage, state.Upgraded, state.Members))
		}
		if maxFailure < 100 && state.CommandTotal > 0 && state.CommandFailed*100 > maxFailure*state.CommandTotal {
			reasons = append(reasons, fmt.Sprintf("command failure rate %.2f%% above allowed %d%% (%d/%d)",
				state.CommandFailurePercent, maxFailure, state.CommandFailed, state.CommandTotal))
		}
		state.Ready = len(reasons) == 0
		state.Reason = strings.Join(reasons, "; ")
	}
	return &updatePromotionGateStatus{
		Enabled:                  true,
		MinCoveragePercent:       minCoverage,
		MaxCommandFailurePercent: maxFailure,
		Rings:                    states,
	}, nil
}
