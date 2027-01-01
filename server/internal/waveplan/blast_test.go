package waveplan

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

func blastFixture(now time.Time) BlastRadiusInput {
	plans := []store.WavePlan{
		{PlanID: "wave-1", Name: "Wave 1 TLS", WaveNumber: 1, Status: StatusActive, AssetIDs: []string{"h1", "h2", "h-missing"}, AlgorithmTargets: []string{"RSA"}},
		{PlanID: "wave-2", Name: "Wave 2 Certs", WaveNumber: 2, Status: StatusPlanned, AssetIDs: []string{"h3"}, AlgorithmTargets: []string{"SHA-1"}, DependsOn: []string{"wave-1"}},
		{PlanID: "wave-3", Name: "Wave 3 Apps", WaveNumber: 3, Status: StatusPlanned, AssetIDs: []string{"h3"}, AlgorithmTargets: []string{"MD5"}, DependsOn: []string{"wave-2"}},
		{PlanID: "wave-4", Name: "Wave 4 Independent", WaveNumber: 4, Status: StatusPlanned, AssetIDs: []string{"h4"}},
		{PlanID: "wave-5", Name: "Wave 5 Completed", WaveNumber: 5, Status: StatusCompleted, AssetIDs: []string{"h4"}, DependsOn: []string{"wave-1"}},
	}
	assets := []store.Asset{
		{HostUUID: "h1", Hostname: "web-1"},
		{HostUUID: "h2", Hostname: "web-2"},
		{HostUUID: "h3", Hostname: "db-1"},
		{HostUUID: "h4", Hostname: "app-1"},
	}
	metadata := map[string]*store.AssetMetadata{
		"h1": {HostUUID: "h1", Owner: "alice", BusinessService: "Payments", Criticality: "critical", Tags: []string{"prod", "pci"}, LifecycleStatus: "active"},
		"h2": {HostUUID: "h2", Criticality: "high", LifecycleStatus: "active"},
		"h3": {HostUUID: "h3", Criticality: "medium", LifecycleStatus: "decommissioned"},
		"h4": {HostUUID: "h4", Criticality: "low", LifecycleStatus: "active"},
	}
	findings := []store.Finding{
		{FindingID: "f1", HostUUID: "h1", Severity: int32(pb.RiskSeverityCritical), Algorithm: "RSA-2048", Status: "open"},
		{FindingID: "f2", HostUUID: "h1", Severity: int32(pb.RiskSeverityHigh), Algorithm: "RSA-2048", Status: "open"},
		{FindingID: "f3", HostUUID: "h2", Severity: int32(pb.RiskSeverityMedium), Algorithm: "RSA-3072", Status: "open"},
		{FindingID: "f4", HostUUID: "h2", Severity: int32(pb.RiskSeverityCritical), Algorithm: "RSA-2048", Status: "remediated"},
		{FindingID: "f5", HostUUID: "h3", Severity: int32(pb.RiskSeverityHigh), Algorithm: "SHA-1", Status: "open"},
		{FindingID: "f6", HostUUID: "h99", Severity: int32(pb.RiskSeverityCritical), Algorithm: "RSA", Status: "open"},
		{FindingID: "f7", HostUUID: "h1", Severity: int32(pb.RiskSeverityLow), Algorithm: "SHA-1", Status: "open"},
		{FindingID: "f8", HostUUID: "h2", Severity: int32(pb.RiskSeverityInfo), Algorithm: "RSA-2048", Status: "accepted_risk"},
	}
	migrations := []store.Migration{
		{CommandID: "cmd-1", HostUUID: "h1", TargetService: "nginx", ConfigPath: "/etc/nginx.conf", State: int32(pb.MigrationStateApplying), ChangeTicket: "CHG-1", UpdatedAt: now.Add(-5 * time.Minute)},
		{CommandID: "cmd-2", HostUUID: "h2", TargetService: "sshd", State: int32(pb.MigrationStateFailed), UpdatedAt: now.Add(-10 * time.Minute)},
		{CommandID: "cmd-3", HostUUID: "h2", TargetService: "nginx", State: int32(pb.MigrationStatePending), DryRun: true, UpdatedAt: now.Add(-3 * time.Minute)},
		{CommandID: "cmd-4", HostUUID: "h3", TargetService: "nginx", State: int32(pb.MigrationStateApplying), UpdatedAt: now.Add(-2 * time.Minute)},
		{CommandID: "cmd-5", HostUUID: "h2", TargetService: "nginx", State: int32(pb.MigrationStateSucceeded), UpdatedAt: now.Add(-20 * time.Minute)},
		{CommandID: "cmd-6", HostUUID: "h1", TargetService: "nginx", State: int32(pb.MigrationStateValidating), UpdatedAt: now.Add(-1 * time.Minute)},
	}
	windows := []store.MitigationWindow{
		{WindowID: "wb", Label: "Freeze", Kind: "blackout", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)},
		{WindowID: "wm", Label: "Window", Kind: "maintenance", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)},
		{WindowID: "wexp", Label: "Expired", Kind: "blackout", StartsAt: now.Add(-2 * time.Hour), EndsAt: now.Add(-time.Hour)},
	}
	return BlastRadiusInput{
		Assets:         assets,
		Metadata:       metadata,
		Findings:       findings,
		Migrations:     migrations,
		Plans:          plans,
		Windows:        windows,
		Settings:       &store.TenantSettings{EnforceMaintenanceWindows: true, RequireChangeTicket: true},
		ApprovalPolicy: &store.MigrationApprovalPolicy{RequiredApprovals: 2},
		Now:            now,
	}
}

func TestComputeBlastRadiusWaveScopeAndRisk(t *testing.T) {
	now := time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
	in := blastFixture(now)
	in.Request = BlastRadiusRequest{WavePlanIDs: []string{"wave-1"}}

	preview, err := ComputeBlastRadius(in)
	if err != nil {
		t.Fatalf("ComputeBlastRadius: %v", err)
	}
	if preview.RiskScore != 54 || preview.RiskLevel != "high" {
		t.Fatalf("risk = %d/%s, want 54/high (factors=%+v)", preview.RiskScore, preview.RiskLevel, preview.RiskFactors)
	}
	wantFactors := []string{
		"critical_findings:10", "high_findings:5", "medium_findings:2", "host_breadth:4",
		"critical_assets:5", "open_migrations:10", "failed_migrations:2",
		"blocked_dependent_waves:6", "active_blackout:10",
	}
	if len(preview.RiskFactors) != len(wantFactors) {
		t.Fatalf("risk factors = %+v, want %d", preview.RiskFactors, len(wantFactors))
	}
	for i, want := range wantFactors {
		got := fmt.Sprintf("%s:%d", preview.RiskFactors[i].Code, preview.RiskFactors[i].Weight)
		if got != want {
			t.Fatalf("factor[%d] = %s, want %s", i, got, want)
		}
	}
	if preview.Scope.Algorithm != "" || len(preview.Scope.EffectiveAlgorithms) != 1 || preview.Scope.EffectiveAlgorithms[0] != "RSA" {
		t.Fatalf("scope algorithms = %+v", preview.Scope)
	}
	if len(preview.Scope.ResolvedHostUUIDs) != 2 || preview.Scope.ResolvedHostUUIDs[0] != "h1" || preview.Scope.ResolvedHostUUIDs[1] != "h2" {
		t.Fatalf("resolved hosts = %+v", preview.Scope.ResolvedHostUUIDs)
	}
	if len(preview.Scope.MissingHostUUIDs) != 1 || preview.Scope.MissingHostUUIDs[0] != "h-missing" {
		t.Fatalf("missing hosts = %+v", preview.Scope.MissingHostUUIDs)
	}
	s := preview.Summary
	if s.HostCount != 2 || s.ActiveHosts != 2 || s.DecommissionedHosts != 0 || s.CriticalAssets != 1 {
		t.Fatalf("host summary = %+v", s)
	}
	if s.OpenFindings != 3 || s.CriticalFindings != 1 || s.HighFindings != 1 || s.MediumFindings != 1 || s.LowFindings != 0 || s.InfoFindings != 0 {
		t.Fatalf("finding summary = %+v", s)
	}
	if preview.FindingsBySeverity["critical"] != 1 || preview.FindingsBySeverity["high"] != 1 || preview.FindingsBySeverity["medium"] != 1 || preview.FindingsBySeverity["low"] != 0 {
		t.Fatalf("findings_by_severity = %+v", preview.FindingsBySeverity)
	}
	if s.OpenMigrations != 2 || s.FailedMigrations != 1 || s.SucceededMigrations != 1 {
		t.Fatalf("migration summary = %+v", s)
	}
	if len(preview.OpenMigrations) != 2 || preview.OpenMigrations[0].CommandID != "cmd-6" || preview.OpenMigrations[0].StateName != "validating" ||
		preview.OpenMigrations[1].CommandID != "cmd-1" || preview.OpenMigrations[1].ChangeTicket != "CHG-1" {
		t.Fatalf("open migrations = %+v", preview.OpenMigrations)
	}
	if len(preview.Algorithms) != 2 || preview.Algorithms[0].Algorithm != "RSA-2048" || preview.Algorithms[0].Findings != 2 ||
		preview.Algorithms[0].Hosts != 1 || preview.Algorithms[1].Algorithm != "RSA-3072" || preview.Algorithms[1].Findings != 1 {
		t.Fatalf("algorithms = %+v", preview.Algorithms)
	}
	if len(preview.Hosts) != 2 {
		t.Fatalf("hosts = %+v", preview.Hosts)
	}
	h1 := preview.Hosts[0]
	if h1.HostUUID != "h1" || h1.Hostname != "web-1" || h1.Criticality != "critical" || h1.Owner != "alice" ||
		h1.BusinessService != "Payments" || len(h1.Tags) != 2 || h1.Decommissioned ||
		h1.OpenFindings != 2 || h1.CriticalFindings != 1 || h1.HighFindings != 1 || h1.OpenMigrations != 2 ||
		len(h1.WavePlanIDs) != 1 || h1.WavePlanIDs[0] != "wave-1" {
		t.Fatalf("host h1 = %+v", h1)
	}
	h2 := preview.Hosts[1]
	if h2.HostUUID != "h2" || h2.Criticality != "high" || h2.OpenFindings != 1 || h2.OpenMigrations != 0 || h2.Tags == nil {
		t.Fatalf("host h2 = %+v", h2)
	}
	if len(preview.Waves) != 1 || preview.Waves[0].PlanID != "wave-1" || preview.Waves[0].Status != StatusActive ||
		len(preview.Waves[0].AssetIDs) != 3 || len(preview.Waves[0].AlgorithmTargets) != 1 {
		t.Fatalf("selected waves = %+v", preview.Waves)
	}
	if s.DependentWaves != 3 || s.BlockedDependentWaves != 2 || len(preview.DependentWaves) != 3 {
		t.Fatalf("dependent waves = %+v summary=%+v", preview.DependentWaves, s)
	}
	d0, d1, d2 := preview.DependentWaves[0], preview.DependentWaves[1], preview.DependentWaves[2]
	if d0.PlanID != "wave-2" || !d0.Blocked || len(d0.BlockedBy) != 1 || d0.BlockedBy[0] != "wave-1" {
		t.Fatalf("dependent[0] = %+v", d0)
	}
	if d1.PlanID != "wave-3" || !d1.Blocked || len(d1.BlockedBy) != 1 || d1.BlockedBy[0] != "wave-2" {
		t.Fatalf("dependent[1] = %+v", d1)
	}
	if d2.PlanID != "wave-5" || d2.Blocked || len(d2.BlockedBy) != 1 || d2.BlockedBy[0] != "wave-1" {
		t.Fatalf("dependent[2] = %+v", d2)
	}
	if s.ActiveBlackoutWindows != 1 || s.ActiveMaintenanceWindows != 1 {
		t.Fatalf("window summary = %+v", s)
	}
	if preview.Policy != (BlastRadiusPolicy{RequiredApprovals: 2, EnforceMaintenanceWindows: true, RequireChangeTicket: true}) {
		t.Fatalf("policy = %+v", preview.Policy)
	}
	if len(preview.Warnings) != 8 {
		t.Fatalf("warnings = %d %+v", len(preview.Warnings), preview.Warnings)
	}
	wantWarnings := []string{
		"1 host(s) in scope were not found in this tenant: h-missing",
		"1 active critical asset(s) in scope",
		"2 planned dependent wave(s) cannot activate until the selected scope completes",
		"2 active migration command(s) already in progress on scope hosts",
		"1 failed active migration transaction(s) in scope",
		`active blackout window "Freeze" blocks active migrations until 2027-06-01T13:00:00Z`,
		"tenant approval policy requires 2 distinct admin approval(s) before active commands are delivered",
		"tenant requires an ITSM change ticket (change_ticket) for active migration commands",
	}
	for i, want := range wantWarnings {
		if preview.Warnings[i] != want {
			t.Fatalf("warning[%d] = %q, want %q", i, preview.Warnings[i], want)
		}
	}
}

func TestComputeBlastRadiusHostScopeDecommissionedAndAlgorithmOverride(t *testing.T) {
	now := time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
	in := blastFixture(now)
	in.Request = BlastRadiusRequest{
		WavePlanIDs: []string{"wave-1", "wave-2"},
		HostUUIDs:   []string{"h4", "h-unknown", "h4"},
		Algorithm:   " sha-1 ",
	}

	preview, err := ComputeBlastRadius(in)
	if err != nil {
		t.Fatalf("ComputeBlastRadius: %v", err)
	}
	if len(preview.Scope.RequestedHostUUIDs) != 2 || preview.Scope.RequestedHostUUIDs[0] != "h-unknown" || preview.Scope.RequestedHostUUIDs[1] != "h4" {
		t.Fatalf("requested hosts = %+v", preview.Scope.RequestedHostUUIDs)
	}
	if preview.Scope.Algorithm != "sha-1" || len(preview.Scope.EffectiveAlgorithms) != 1 || preview.Scope.EffectiveAlgorithms[0] != "sha-1" {
		t.Fatalf("effective algorithm = %+v", preview.Scope)
	}
	if len(preview.Scope.ResolvedHostUUIDs) != 4 || len(preview.Scope.MissingHostUUIDs) != 2 ||
		preview.Scope.MissingHostUUIDs[0] != "h-missing" || preview.Scope.MissingHostUUIDs[1] != "h-unknown" {
		t.Fatalf("resolved=%+v missing=%+v", preview.Scope.ResolvedHostUUIDs, preview.Scope.MissingHostUUIDs)
	}
	if preview.Summary.HostCount != 4 || preview.Summary.ActiveHosts != 3 || preview.Summary.DecommissionedHosts != 1 ||
		preview.Summary.CriticalAssets != 1 {
		t.Fatalf("host summary = %+v", preview.Summary)
	}
	// SHA-1 override: f5 (h3, high) + f7 (h1, low); RSA findings excluded.
	if preview.Summary.OpenFindings != 2 || preview.Summary.HighFindings != 1 || preview.Summary.LowFindings != 1 ||
		preview.Summary.CriticalFindings != 0 || preview.Summary.MediumFindings != 0 {
		t.Fatalf("finding summary = %+v", preview.Summary)
	}
	if len(preview.Algorithms) != 1 || preview.Algorithms[0].Algorithm != "SHA-1" || preview.Algorithms[0].Findings != 2 || preview.Algorithms[0].Hosts != 2 {
		t.Fatalf("algorithms = %+v", preview.Algorithms)
	}
	var h3 *BlastRadiusHost
	for i := range preview.Hosts {
		if preview.Hosts[i].HostUUID == "h3" {
			h3 = &preview.Hosts[i]
		}
	}
	if h3 == nil || !h3.Decommissioned || h3.LifecycleStatus != "decommissioned" {
		t.Fatalf("h3 = %+v", h3)
	}
	// Selected wave-1 + wave-2; wave-2 excluded from dependents even though it
	// depends on wave-1. wave-3 is planned and blocked; wave-5 is completed.
	if preview.Summary.SelectedWaves != 2 || preview.Summary.DependentWaves != 2 || preview.Summary.BlockedDependentWaves != 1 {
		t.Fatalf("wave summary = %+v deps=%+v", preview.Summary, preview.DependentWaves)
	}
	if preview.DependentWaves[0].PlanID != "wave-3" || !preview.DependentWaves[0].Blocked ||
		preview.DependentWaves[1].PlanID != "wave-5" || preview.DependentWaves[1].Blocked {
		t.Fatalf("dependents = %+v", preview.DependentWaves)
	}
	if preview.Warnings[0] != "2 host(s) in scope were not found in this tenant: h-missing, h-unknown" {
		t.Fatalf("missing warning = %q", preview.Warnings[0])
	}
	foundDecommissioned, foundCritical := false, false
	for _, w := range preview.Warnings {
		if w == "1 decommissioned asset(s) in scope" {
			foundDecommissioned = true
		}
		if w == "1 active critical asset(s) in scope" {
			foundCritical = true
		}
	}
	if !foundDecommissioned || !foundCritical {
		t.Fatalf("warnings = %+v", preview.Warnings)
	}
}

func TestComputeBlastRadiusValidationAndRiskBoundaries(t *testing.T) {
	now := time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
	in := blastFixture(now)
	if _, err := ComputeBlastRadius(in); !errors.Is(err, ErrBlastRadiusEmptyScope) {
		t.Fatalf("empty scope err = %v, want ErrBlastRadiusEmptyScope", err)
	}

	in.Request = BlastRadiusRequest{HostUUIDs: make([]string, MaxBlastRadiusHosts+1)}
	for i := range in.Request.HostUUIDs {
		in.Request.HostUUIDs[i] = fmt.Sprintf("host-%d", i)
	}
	if _, err := ComputeBlastRadius(in); !errors.Is(err, ErrBlastRadiusTooManyHosts) {
		t.Fatalf("too many hosts err = %v, want ErrBlastRadiusTooManyHosts", err)
	}

	in.Request = BlastRadiusRequest{WavePlanIDs: make([]string, MaxBlastRadiusWaves+1)}
	for i := range in.Request.WavePlanIDs {
		in.Request.WavePlanIDs[i] = fmt.Sprintf("wave-%d", i)
	}
	if _, err := ComputeBlastRadius(in); !errors.Is(err, ErrBlastRadiusTooManyWaves) {
		t.Fatalf("too many waves err = %v", err)
	}

	in.Request = BlastRadiusRequest{WavePlanIDs: []string{"missing-plan"}}
	if _, err := ComputeBlastRadius(in); !errors.Is(err, ErrBlastRadiusUnknownPlan) || !strings.Contains(err.Error(), "missing-plan") {
		t.Fatalf("unknown plan err = %v", err)
	}

	for _, tc := range []struct {
		score int
		want  string
	}{
		{0, "low"}, {19, "low"}, {20, "medium"}, {44, "medium"},
		{45, "high"}, {69, "high"}, {70, "critical"}, {100, "critical"},
	} {
		if got := BlastRiskLevel(tc.score); got != tc.want {
			t.Fatalf("BlastRiskLevel(%d) = %s, want %s", tc.score, got, tc.want)
		}
	}

	// Weak/empty scope with no active windows yields a low risk preview and no
	// maintenance/blackout warnings.
	in = blastFixture(now)
	in.Windows = nil
	in.Settings = nil
	in.ApprovalPolicy = nil
	in.Request = BlastRadiusRequest{WavePlanIDs: []string{"wave-4"}}
	preview, err := ComputeBlastRadius(in)
	if err != nil {
		t.Fatalf("wave-4 preview: %v", err)
	}
	if preview.Summary.HostCount != 1 || preview.Summary.OpenFindings != 0 || preview.RiskScore != 2 || preview.RiskLevel != "low" {
		t.Fatalf("wave-4 preview = score %d/%s summary=%+v", preview.RiskScore, preview.RiskLevel, preview.Summary)
	}
	if preview.Policy != (BlastRadiusPolicy{}) {
		t.Fatalf("nil settings policy = %+v", preview.Policy)
	}
	if preview.Warnings == nil || len(preview.Warnings) != 0 {
		t.Fatalf("wave-4 warnings = %+v", preview.Warnings)
	}

	// Many factors cap the total score at 100.
	in = blastFixture(now)
	in.Assets = nil
	in.Metadata = map[string]*store.AssetMetadata{}
	in.Plans = []store.WavePlan{{PlanID: "wave-1", Name: "Big", WaveNumber: 1, Status: StatusActive, AssetIDs: []string{"h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8", "h9", "h10"}}}
	in.Findings = nil
	for i := 0; i < 10; i++ {
		host := fmt.Sprintf("h%d", i+1)
		in.Assets = append(in.Assets, store.Asset{HostUUID: host, Hostname: host})
		in.Metadata[host] = &store.AssetMetadata{HostUUID: host, Criticality: "critical", LifecycleStatus: "active"}
		for _, sev := range []int32{
			int32(pb.RiskSeverityCritical), int32(pb.RiskSeverityHigh),
			int32(pb.RiskSeverityMedium), int32(pb.RiskSeverityLow),
		} {
			in.Findings = append(in.Findings, store.Finding{
				FindingID: fmt.Sprintf("f-%s-%d", host, sev), HostUUID: host, Severity: sev,
				Algorithm: "RSA-2048", Status: "open",
			})
		}
	}
	in.Migrations = nil
	for i := 0; i < 5; i++ {
		in.Migrations = append(in.Migrations, store.Migration{
			CommandID: fmt.Sprintf("c-%d", i), HostUUID: "h1", State: int32(pb.MigrationStateApplying), UpdatedAt: now,
		})
	}
	in.Windows = nil
	in.Settings = &store.TenantSettings{EnforceMaintenanceWindows: true}
	in.Request = BlastRadiusRequest{WavePlanIDs: []string{"wave-1"}}
	preview, err = ComputeBlastRadius(in)
	if err != nil {
		t.Fatalf("capped preview: %v", err)
	}
	if preview.RiskScore != 100 || preview.RiskLevel != "critical" {
		t.Fatalf("capped risk = %d/%s, want 100/critical", preview.RiskScore, preview.RiskLevel)
	}
	foundOutside := false
	for _, f := range preview.RiskFactors {
		if f.Code == "outside_maintenance_window" && f.Weight == 5 {
			foundOutside = true
		}
	}
	if !foundOutside {
		t.Fatalf("missing outside_maintenance_window factor: %+v", preview.RiskFactors)
	}
}
