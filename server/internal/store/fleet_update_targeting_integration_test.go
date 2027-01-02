package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestAgentGroupIDsForHostAndUpdatePolicyTargetingLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "ut-live-a-" + suffix
	tenantB := "ut-live-b-" + suffix
	hostWin := "ut-win-" + suffix
	hostLin := "ut-lin-" + suffix
	hostOther := "ut-other-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agent_groups WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agent_update_policies WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM asset_metadata WHERE host_uuid IN ($1,$2,$3)`, hostWin, hostLin, hostOther)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid IN ($1,$2,$3)`, hostWin, hostLin, hostOther)
	})
	for _, asset := range []struct {
		host, os, tenant string
	}{
		{hostWin, "Windows Server 2022", tenantA},
		{hostLin, "Linux", tenantA},
		{hostOther, "Windows Server 2022", tenantB},
	} {
		if _, err := pg.pool.Exec(ctx, `
INSERT INTO assets (host_uuid, hostname, os_name, os_version, arch, execution_mode, tenant_id, managed_agent)
VALUES ($1,$1,$2,'1','x86_64',2,$3,true)`, asset.host, asset.os, asset.tenant); err != nil {
			t.Fatalf("insert asset %s: %v", asset.host, err)
		}
	}
	if err := pg.UpsertAssetMetadata(ctx, &AssetMetadata{
		HostUUID: hostWin, BusinessService: "Finance", Criticality: "critical",
		Tags: []string{"prod"}, LifecycleStatus: "active",
	}, "test"); err != nil {
		t.Fatalf("metadata win: %v", err)
	}
	if err := pg.UpsertAssetMetadata(ctx, &AssetMetadata{
		HostUUID: hostLin, BusinessService: "Engineering", Criticality: "medium",
		Tags: []string{"dev"}, LifecycleStatus: "active",
	}, "test"); err != nil {
		t.Fatalf("metadata lin: %v", err)
	}

	gWin := AgentGroup{TenantID: tenantA, Name: "Finance Windows", Priority: 10, Enabled: true,
		MatchOS: []string{"windows"}, MatchBusinessServices: []string{"finance"}}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &gWin); err != nil {
		t.Fatalf("create gWin: %v", err)
	}
	gProd := AgentGroup{TenantID: tenantA, Name: "Prod", Priority: 20, Enabled: true,
		MatchTags: []string{"prod"}}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &gProd); err != nil {
		t.Fatalf("create gProd: %v", err)
	}
	gDisabled := AgentGroup{TenantID: tenantA, Name: "Disabled Prod", Priority: 1, Enabled: false,
		MatchTags: []string{"prod"}}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &gDisabled); err != nil {
		t.Fatalf("create gDisabled: %v", err)
	}
	gOther := AgentGroup{TenantID: tenantB, Name: "Other Windows", Priority: 10, Enabled: true,
		MatchOS: []string{"windows"}}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantB, &gOther); err != nil {
		t.Fatalf("create gOther: %v", err)
	}

	ids, err := pg.AgentGroupIDsForHost(ctx, tenantA, hostWin)
	if err != nil || len(ids) != 2 || ids[0] != gWin.GroupID || ids[1] != gProd.GroupID {
		t.Fatalf("win group ids = %v err=%v", ids, err)
	}
	ids, err = pg.AgentGroupIDsForHost(ctx, tenantA, hostLin)
	if err != nil || len(ids) != 0 {
		t.Fatalf("linux group ids = %v err=%v", ids, err)
	}
	ids, err = pg.AgentGroupIDsForHost(ctx, tenantB, hostOther)
	if err != nil || len(ids) != 1 || ids[0] != gOther.GroupID {
		t.Fatalf("other host ids = %v err=%v", ids, err)
	}
	ids, err = pg.AgentGroupIDsForHost(ctx, tenantB, hostWin)
	if err != nil || len(ids) != 0 {
		t.Fatalf("cross-tenant host ids = %v err=%v", ids, err)
	}
	ids, err = pg.AgentGroupIDsForHost(ctx, tenantA, "missing-"+suffix)
	if err != nil || len(ids) != 0 {
		t.Fatalf("missing host ids = %v err=%v", ids, err)
	}

	// Update policy target groups round-trip, update and clear.
	pol, err := pg.GetAgentUpdatePolicy(ctx, tenantA)
	if err != nil || pol.TargetGroupIDs == nil || len(pol.TargetGroupIDs) != 0 ||
		pol.PromotionMinCoveragePercent != 0 || pol.PromotionMaxCommandFailurePercent != 100 {
		t.Fatalf("default policy = %+v err=%v", pol, err)
	}
	pol.Channel = "canary"
	pol.RolloutPercent = 40
	pol.TargetGroupIDs = []string{gWin.GroupID, gProd.GroupID}
	if err := pg.UpsertAgentUpdatePolicy(ctx, tenantA, pol, "admin-a"); err != nil {
		t.Fatalf("upsert targeted policy: %v", err)
	}
	got, err := pg.GetAgentUpdatePolicy(ctx, tenantA)
	if err != nil || got.Channel != "canary" || got.RolloutPercent != 40 ||
		len(got.TargetGroupIDs) != 2 || got.TargetGroupIDs[0] != gWin.GroupID || got.TargetGroupIDs[1] != gProd.GroupID ||
		got.UpdatedBy != "admin-a" {
		t.Fatalf("stored targeted policy = %+v err=%v", got, err)
	}
	otherPol, err := pg.GetAgentUpdatePolicy(ctx, tenantB)
	if err != nil || len(otherPol.TargetGroupIDs) != 0 {
		t.Fatalf("tenant B policy = %+v err=%v", otherPol, err)
	}
	got.TargetGroupIDs = []string{}
	if err := pg.UpsertAgentUpdatePolicy(ctx, tenantA, got, "admin-b"); err != nil {
		t.Fatalf("clear policy targets: %v", err)
	}
	cleared, err := pg.GetAgentUpdatePolicy(ctx, tenantA)
	if err != nil || cleared.TargetGroupIDs == nil || len(cleared.TargetGroupIDs) != 0 || cleared.Channel != "canary" {
		t.Fatalf("cleared policy = %+v err=%v", cleared, err)
	}
	if cleared.RolloutRings == nil || len(cleared.RolloutRings) != 0 {
		t.Fatalf("default rings = %+v err=%v", cleared.RolloutRings, err)
	}

	// Staged rollout rings and promotion gate round-trip, update and clear.
	cleared.PromotionMinCoveragePercent = 90
	cleared.PromotionMaxCommandFailurePercent = 5
	cleared.RolloutRings = []AgentUpdateRing{
		{Name: "canary", TargetGroupIDs: []string{gWin.GroupID}, RolloutPercent: 10},
		{Name: "broad", TargetGroupIDs: []string{}, RolloutPercent: 100},
	}
	if err := pg.UpsertAgentUpdatePolicy(ctx, tenantA, cleared, "admin-c"); err != nil {
		t.Fatalf("upsert rings: %v", err)
	}
	withRings, err := pg.GetAgentUpdatePolicy(ctx, tenantA)
	if err != nil || len(withRings.RolloutRings) != 2 ||
		withRings.RolloutRings[0].Name != "canary" || withRings.RolloutRings[0].RolloutPercent != 10 ||
		len(withRings.RolloutRings[0].TargetGroupIDs) != 1 || withRings.RolloutRings[0].TargetGroupIDs[0] != gWin.GroupID ||
		withRings.RolloutRings[1].Name != "broad" || len(withRings.RolloutRings[1].TargetGroupIDs) != 0 ||
		withRings.PromotionMinCoveragePercent != 90 || withRings.PromotionMaxCommandFailurePercent != 5 ||
		withRings.UpdatedBy != "admin-c" {
		t.Fatalf("stored rings = %+v err=%v", withRings.RolloutRings, err)
	}
	otherRings, err := pg.GetAgentUpdatePolicy(ctx, tenantB)
	if err != nil || len(otherRings.RolloutRings) != 0 {
		t.Fatalf("tenant B rings = %+v err=%v", otherRings.RolloutRings, err)
	}
	withRings.RolloutRings = []AgentUpdateRing{{Name: "early", TargetGroupIDs: []string{gProd.GroupID}, RolloutPercent: 50}}
	if err := pg.UpsertAgentUpdatePolicy(ctx, tenantA, withRings, "admin-d"); err != nil {
		t.Fatalf("update rings: %v", err)
	}
	updatedRings, err := pg.GetAgentUpdatePolicy(ctx, tenantA)
	if err != nil || len(updatedRings.RolloutRings) != 1 || updatedRings.RolloutRings[0].Name != "early" ||
		updatedRings.RolloutRings[0].RolloutPercent != 50 || updatedRings.RolloutRings[0].TargetGroupIDs[0] != gProd.GroupID ||
		updatedRings.PromotionMinCoveragePercent != 90 || updatedRings.PromotionMaxCommandFailurePercent != 5 {
		t.Fatalf("updated rings = %+v err=%v", updatedRings.RolloutRings, err)
	}
	updatedRings.RolloutRings = []AgentUpdateRing{}
	updatedRings.PromotionMinCoveragePercent = 0
	updatedRings.PromotionMaxCommandFailurePercent = 100
	if err := pg.UpsertAgentUpdatePolicy(ctx, tenantA, updatedRings, "admin-e"); err != nil {
		t.Fatalf("clear rings: %v", err)
	}
	finalRings, err := pg.GetAgentUpdatePolicy(ctx, tenantA)
	if err != nil || finalRings.RolloutRings == nil || len(finalRings.RolloutRings) != 0 ||
		finalRings.PromotionMinCoveragePercent != 0 || finalRings.PromotionMaxCommandFailurePercent != 100 {
		t.Fatalf("cleared rings = %+v err=%v", finalRings.RolloutRings, err)
	}
}
