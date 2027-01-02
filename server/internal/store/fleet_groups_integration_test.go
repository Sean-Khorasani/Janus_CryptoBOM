package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestFleetAgentGroupsConfigInheritanceLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "fg-live-a-" + suffix
	tenantB := "fg-live-b-" + suffix
	hostWin := "fg-win-" + suffix
	hostLin := "fg-lin-" + suffix
	hostOther := "fg-other-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agent_groups WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agent_profile_mappings WHERE host_uuid IN ($1,$2,$3)`, hostWin, hostLin, hostOther)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM asset_metadata WHERE host_uuid IN ($1,$2,$3)`, hostWin, hostLin, hostOther)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid IN ($1,$2,$3)`, hostWin, hostLin, hostOther)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM config_profiles WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM fleet_configs WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
	})

	insertAsset := func(host, hostname, osName, tenant string) {
		t.Helper()
		if _, err := pg.pool.Exec(ctx, `
INSERT INTO assets (host_uuid, hostname, os_name, os_version, arch, execution_mode, tenant_id)
VALUES ($1,$2,$3,'1','x86_64',2,$4)
ON CONFLICT (host_uuid) DO UPDATE SET hostname=EXCLUDED.hostname, os_name=EXCLUDED.os_name, tenant_id=EXCLUDED.tenant_id`,
			host, hostname, osName, tenant); err != nil {
			t.Fatalf("insert asset %s: %v", host, err)
		}
	}
	insertAsset(hostWin, "fin-win", "Windows Server 2022", tenantA)
	insertAsset(hostLin, "eng-linux", "Linux", tenantA)
	insertAsset(hostOther, "other-root", "Linux", tenantB)
	if err := pg.UpsertAssetMetadata(ctx, &AssetMetadata{
		HostUUID: hostWin, Owner: "alice", BusinessService: "Finance", Criticality: "critical",
		Tags: []string{"prod", "finance"}, LifecycleStatus: "active",
	}, "test"); err != nil {
		t.Fatalf("metadata fin-win: %v", err)
	}
	if err := pg.UpsertAssetMetadata(ctx, &AssetMetadata{
		HostUUID: hostLin, Owner: "bob", BusinessService: "Engineering", Criticality: "medium",
		Tags: []string{"linux"}, LifecycleStatus: "active",
	}, "test"); err != nil {
		t.Fatalf("metadata linux: %v", err)
	}
	if err := pg.UpsertAssetMetadata(ctx, &AssetMetadata{
		HostUUID: hostOther, Owner: "carol", BusinessService: "Finance", Criticality: "critical",
		Tags: []string{"prod"}, LifecycleStatus: "active",
	}, "test"); err != nil {
		t.Fatalf("metadata other: %v", err)
	}
	if err := pg.UpdateFleetConfigForTenant(ctx, tenantA, &FleetConfig{
		ExcludeDirs: "base", MinKeySize: 3072, ScanSchedule: "weekly", LLMApiUrl: "https://base.example/v1",
	}); err != nil {
		t.Fatalf("base fleet config: %v", err)
	}
	if err := pg.UpdateFleetConfigForTenant(ctx, tenantB, &FleetConfig{
		ExcludeDirs: "other-base", MinKeySize: 2048, ScanSchedule: "daily", LLMApiUrl: "https://other.example/v1",
	}); err != nil {
		t.Fatalf("other fleet config: %v", err)
	}

	pLow := ConfigProfile{TenantID: tenantA, Name: "grp-low", ExcludeDirs: "grp-low",
		MinKeySize: 0, ScanSchedule: "", LLMApiUrl: "https://low.example/v1"}
	if err := pg.CreateConfigProfileForTenant(ctx, tenantA, &pLow); err != nil {
		t.Fatalf("profile low: %v", err)
	}
	pHigh := ConfigProfile{TenantID: tenantA, Name: "grp-high", MinKeySize: 4096,
		ScanSchedule: "hourly", LLMApiUrl: "https://high.example/v1"}
	if err := pg.CreateConfigProfileForTenant(ctx, tenantA, &pHigh); err != nil {
		t.Fatalf("profile high: %v", err)
	}
	pDirect := ConfigProfile{TenantID: tenantA, Name: "direct", ExcludeDirs: "direct", LLMApiKey: "direct-secret"}
	if err := pg.CreateConfigProfileForTenant(ctx, tenantA, &pDirect); err != nil {
		t.Fatalf("profile direct: %v", err)
	}
	pOther := ConfigProfile{TenantID: tenantB, Name: "other", ExcludeDirs: "other", MinKeySize: 1024}
	if err := pg.CreateConfigProfileForTenant(ctx, tenantB, &pOther); err != nil {
		t.Fatalf("profile other: %v", err)
	}

	gLow := AgentGroup{
		TenantID: tenantA, Name: "Finance Windows", Priority: 20, Enabled: true, ProfileID: pLow.ProfileID,
		MatchOS: []string{"windows"}, MatchBusinessServices: []string{"finance"}, CreatedBy: "op-a",
	}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &gLow); err != nil {
		t.Fatalf("create gLow: %v", err)
	}
	if gLow.GroupID == "" || gLow.CreatedAt.IsZero() || gLow.UpdatedAt.IsZero() {
		t.Fatalf("gLow after create = %+v", gLow)
	}
	gHigh := AgentGroup{
		TenantID: tenantA, Name: "Prod Critical", Priority: 10, Enabled: true, ProfileID: pHigh.ProfileID,
		MatchTags: []string{"PROD"}, MatchCriticalities: []string{"critical"}, CreatedBy: "op-a",
	}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &gHigh); err != nil {
		t.Fatalf("create gHigh: %v", err)
	}
	gDisabled := AgentGroup{
		TenantID: tenantA, Name: "Disabled Linux", Priority: 5, Enabled: false, ProfileID: pDirect.ProfileID,
		StaticHostUUIDs: []string{hostLin},
	}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &gDisabled); err != nil {
		t.Fatalf("create gDisabled: %v", err)
	}
	gOther := AgentGroup{
		TenantID: tenantB, Name: "Other Finance", Priority: 1, Enabled: true, ProfileID: pOther.ProfileID,
		MatchBusinessServices: []string{"finance"},
	}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantB, &gOther); err != nil {
		t.Fatalf("create gOther: %v", err)
	}

	// Effective config for fin-win inherits base -> low-precedence group ->
	// high-precedence group (lower priority number wins).
	eff, err := pg.GetConfigForAgent(ctx, hostWin)
	if err != nil {
		t.Fatalf("effective config: %v", err)
	}
	if eff.ExcludeDirs != "grp-low" || eff.MinKeySize != 4096 || eff.ScanSchedule != "hourly" ||
		eff.LLMApiUrl != "https://high.example/v1" || eff.LLMApiKey != "" || eff.ProfileID != "" {
		t.Fatalf("effective config = %+v", eff)
	}
	if len(eff.AppliedGroups) != 2 || eff.AppliedGroups[0].GroupID != gHigh.GroupID ||
		eff.AppliedGroups[0].Name != "Prod Critical" || eff.AppliedGroups[0].Priority != 10 ||
		eff.AppliedGroups[1].GroupID != gLow.GroupID {
		t.Fatalf("applied groups = %+v", eff.AppliedGroups)
	}

	// eng-linux only matches the disabled group, so base values remain.
	linEff, err := pg.GetConfigForAgent(ctx, hostLin)
	if err != nil {
		t.Fatalf("linux effective config: %v", err)
	}
	if linEff.ExcludeDirs != "base" || linEff.MinKeySize != 3072 || linEff.ScanSchedule != "weekly" ||
		linEff.LLMApiUrl != "https://base.example/v1" || linEff.ProfileID != "" || len(linEff.AppliedGroups) != 0 {
		t.Fatalf("linux effective config = %+v", linEff)
	}

	// Tenant B host gets tenant B base + tenant B group, never tenant A config.
	otherEff, err := pg.GetConfigForAgent(ctx, hostOther)
	if err != nil {
		t.Fatalf("other effective config: %v", err)
	}
	if otherEff.ExcludeDirs != "other" || otherEff.MinKeySize != 1024 || otherEff.ScanSchedule != "daily" ||
		len(otherEff.AppliedGroups) != 1 || otherEff.AppliedGroups[0].GroupID != gOther.GroupID {
		t.Fatalf("other tenant effective config = %+v", otherEff)
	}

	// Direct profile mapping overrides group/base values.
	if err := pg.MapAgentToProfileForTenant(ctx, tenantA, hostWin, pDirect.ProfileID); err != nil {
		t.Fatalf("map direct profile: %v", err)
	}
	eff, err = pg.GetConfigForAgent(ctx, hostWin)
	if err != nil {
		t.Fatalf("effective config after direct mapping: %v", err)
	}
	if eff.ExcludeDirs != "direct" || eff.MinKeySize != 4096 || eff.ScanSchedule != "hourly" ||
		eff.LLMApiUrl != "https://high.example/v1" || eff.LLMApiKey != "direct-secret" ||
		eff.ProfileID != pDirect.ProfileID || len(eff.AppliedGroups) != 2 {
		t.Fatalf("effective config with direct mapping = %+v", eff)
	}

	// Disabling the high-precedence group falls back to the lower group.
	gHigh.Enabled = false
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &gHigh); err != nil {
		t.Fatalf("disable gHigh: %v", err)
	}
	eff, err = pg.GetConfigForAgent(ctx, hostWin)
	if err != nil {
		t.Fatalf("effective config after disable: %v", err)
	}
	if eff.MinKeySize != 3072 || eff.ScanSchedule != "weekly" || eff.LLMApiUrl != "https://low.example/v1" ||
		eff.ExcludeDirs != "direct" || len(eff.AppliedGroups) != 1 || eff.AppliedGroups[0].GroupID != gLow.GroupID {
		t.Fatalf("effective config after disable = %+v", eff)
	}

	// Membership preview matches dynamic selectors and excludes other tenants.
	members, err := pg.ListAgentGroupMembersForTenant(ctx, tenantA, gLow.GroupID)
	if err != nil {
		t.Fatalf("list members: %v", err)
	}
	if len(members) != 1 || members[0].HostUUID != hostWin || members[0].OSName != "Windows Server 2022" ||
		members[0].BusinessService != "Finance" || members[0].Criticality != "critical" {
		t.Fatalf("group members = %+v", members)
	}
	gStatic := AgentGroup{
		TenantID: tenantA, Name: "Static Linux", Priority: 50, Enabled: true, ProfileID: pDirect.ProfileID,
		StaticHostUUIDs: []string{hostLin},
	}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &gStatic); err != nil {
		t.Fatalf("create static group: %v", err)
	}
	staticMembers, err := pg.ListAgentGroupMembersForTenant(ctx, tenantA, gStatic.GroupID)
	if err != nil || len(staticMembers) != 1 || staticMembers[0].HostUUID != hostLin {
		t.Fatalf("static members = %+v err=%v", staticMembers, err)
	}

	// List order is priority ASC then name ASC and tenant scoped.
	groups, err := pg.ListAgentGroupsForTenant(ctx, tenantA)
	if err != nil {
		t.Fatalf("list groups: %v", err)
	}
	if len(groups) != 4 || groups[0].GroupID != gDisabled.GroupID || groups[1].GroupID != gHigh.GroupID ||
		groups[2].GroupID != gLow.GroupID || groups[3].GroupID != gStatic.GroupID {
		t.Fatalf("ordered groups = %+v", groups)
	}
	if _, err := pg.GetAgentGroupForTenant(ctx, tenantB, gLow.GroupID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err = %v, want ErrNoRows", err)
	}
	if deleted, err := pg.DeleteAgentGroupForTenant(ctx, tenantB, gLow.GroupID); err != nil || deleted {
		t.Fatalf("cross-tenant delete = %v err=%v", deleted, err)
	}

	// Cross-tenant group ID update and cross-tenant profile reference fail.
	hijack := AgentGroup{
		GroupID: gLow.GroupID, TenantID: tenantB, Name: "Hijack", Priority: 1, Enabled: true,
		StaticHostUUIDs: []string{hostOther},
	}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantB, &hijack); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant update err = %v, want ErrNoRows", err)
	}
	badProfile := AgentGroup{
		TenantID: tenantA, Name: "Cross Profile", Priority: 60, Enabled: true, ProfileID: pOther.ProfileID,
		StaticHostUUIDs: []string{hostLin},
	}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &badProfile); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant profile err = %v, want ErrNoRows", err)
	}
	// Duplicate name case-insensitive rejected by unique index.
	dup := AgentGroup{
		TenantID: tenantA, Name: "finance windows", Priority: 70, Enabled: true,
		StaticHostUUIDs: []string{hostWin},
	}
	if err := pg.CreateAgentGroupForTenant(ctx, tenantA, &dup); err == nil {
		t.Fatal("duplicate group name should fail")
	}

	// Deleting a referenced profile clears the group profile reference (FK SET NULL).
	if err := pg.DeleteConfigProfileForTenant(ctx, tenantA, pDirect.ProfileID); err != nil {
		t.Fatalf("delete direct profile: %v", err)
	}
	reloadedStatic, err := pg.GetAgentGroupForTenant(ctx, tenantA, gStatic.GroupID)
	if err != nil || reloadedStatic.ProfileID != "" {
		t.Fatalf("reloaded static group = %+v err=%v", reloadedStatic, err)
	}
	// Direct mapping was removed by profile deletion cascade.
	eff, err = pg.GetConfigForAgent(ctx, hostWin)
	if err != nil || eff.ProfileID != "" || eff.ExcludeDirs != "grp-low" || eff.LLMApiKey != "" {
		t.Fatalf("effective config after profile delete = %+v err=%v", eff, err)
	}

	// Delete returns true once, then false; membership lookup then 404s.
	if deleted, err := pg.DeleteAgentGroupForTenant(ctx, tenantA, gLow.GroupID); err != nil || !deleted {
		t.Fatalf("delete gLow = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteAgentGroupForTenant(ctx, tenantA, gLow.GroupID); err != nil || deleted {
		t.Fatalf("second delete gLow = %v err=%v", deleted, err)
	}
	if _, err := pg.ListAgentGroupMembersForTenant(ctx, tenantA, gLow.GroupID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("members of deleted group err = %v, want ErrNoRows", err)
	}
}
