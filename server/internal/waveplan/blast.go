package waveplan

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	MaxBlastRadiusHosts = 500
	MaxBlastRadiusWaves = 50
)

var (
	// ErrBlastRadiusEmptyScope is returned when neither wave_plan_ids nor
	// host_uuids were supplied.
	ErrBlastRadiusEmptyScope = errors.New("at least one of host_uuids or wave_plan_ids is required")
	// ErrBlastRadiusTooManyHosts is returned when the host scope exceeds the cap.
	ErrBlastRadiusTooManyHosts = errors.New("host_uuids must contain at most 500 entries")
	// ErrBlastRadiusTooManyWaves is returned when the wave scope exceeds the cap.
	ErrBlastRadiusTooManyWaves = errors.New("wave_plan_ids must contain at most 50 entries")
	// ErrBlastRadiusUnknownPlan is returned when a requested wave plan does not
	// exist in the caller's tenant.
	ErrBlastRadiusUnknownPlan = errors.New("wave plan not found")
)

// BlastRadiusRequest is the bulk scope for a read-only migration blast-radius
// preview. Wave plans contribute their asset_ids and algorithm_targets;
// explicit host_uuids and algorithm further narrow or extend the scope.
type BlastRadiusRequest struct {
	WavePlanIDs []string `json:"wave_plan_ids,omitempty"`
	HostUUIDs   []string `json:"host_uuids,omitempty"`
	Algorithm   string   `json:"algorithm,omitempty"`
}

// BlastRadiusInput bundles the tenant-scoped data needed to compute a preview.
type BlastRadiusInput struct {
	Request        BlastRadiusRequest
	Assets         []store.Asset
	Metadata       map[string]*store.AssetMetadata
	Findings       []store.Finding
	Migrations     []store.Migration
	Plans          []store.WavePlan
	Windows        []store.MitigationWindow
	Settings       *store.TenantSettings
	ApprovalPolicy *store.MigrationApprovalPolicy
	Now            time.Time
}

// BlastRadiusPolicy echoes the tenant governance gates that apply to active
// migration commands in this scope.
type BlastRadiusPolicy struct {
	RequiredApprovals         int  `json:"required_approvals"`
	EnforceMaintenanceWindows bool `json:"enforce_maintenance_windows"`
	RequireChangeTicket       bool `json:"require_change_ticket"`
}

// BlastRadiusScope describes how the requested bulk scope resolved.
type BlastRadiusScope struct {
	RequestedHostUUIDs   []string `json:"requested_host_uuids"`
	RequestedWavePlanIDs []string `json:"requested_wave_plan_ids"`
	ResolvedHostUUIDs    []string `json:"resolved_host_uuids"`
	MissingHostUUIDs     []string `json:"missing_host_uuids"`
	Algorithm            string   `json:"algorithm,omitempty"`
	EffectiveAlgorithms  []string `json:"effective_algorithms"`
}

// BlastRadiusSummary aggregates the preview counts.
type BlastRadiusSummary struct {
	HostCount                int `json:"host_count"`
	ActiveHosts              int `json:"active_hosts"`
	DecommissionedHosts      int `json:"decommissioned_hosts"`
	CriticalAssets           int `json:"critical_assets"`
	OpenFindings             int `json:"open_findings"`
	CriticalFindings         int `json:"critical_findings"`
	HighFindings             int `json:"high_findings"`
	MediumFindings           int `json:"medium_findings"`
	LowFindings              int `json:"low_findings"`
	InfoFindings             int `json:"info_findings"`
	OpenMigrations           int `json:"open_migrations"`
	FailedMigrations         int `json:"failed_migrations"`
	SucceededMigrations      int `json:"succeeded_migrations"`
	SelectedWaves            int `json:"selected_waves"`
	DependentWaves           int `json:"dependent_waves"`
	BlockedDependentWaves    int `json:"blocked_dependent_waves"`
	ActiveBlackoutWindows    int `json:"active_blackout_windows"`
	ActiveMaintenanceWindows int `json:"active_maintenance_windows"`
	Algorithms               int `json:"algorithms"`
}

// BlastRadiusHost is one resolved host in the blast-radius scope.
type BlastRadiusHost struct {
	HostUUID         string   `json:"host_uuid"`
	Hostname         string   `json:"hostname"`
	Criticality      string   `json:"criticality"`
	Owner            string   `json:"owner,omitempty"`
	BusinessService  string   `json:"business_service,omitempty"`
	Tags             []string `json:"tags"`
	LifecycleStatus  string   `json:"lifecycle_status"`
	Decommissioned   bool     `json:"decommissioned"`
	OpenFindings     int      `json:"open_findings"`
	CriticalFindings int      `json:"critical_findings"`
	HighFindings     int      `json:"high_findings"`
	OpenMigrations   int      `json:"open_migrations"`
	WavePlanIDs      []string `json:"wave_plan_ids"`
}

// BlastRadiusWave is one explicitly requested wave plan in scope.
type BlastRadiusWave struct {
	PlanID           string   `json:"plan_id"`
	Name             string   `json:"name"`
	WaveNumber       int      `json:"wave_number"`
	Status           string   `json:"status"`
	AssetIDs         []string `json:"asset_ids"`
	AlgorithmTargets []string `json:"algorithm_targets"`
}

// BlastRadiusDependentWave is a wave plan that transitively depends on at
// least one requested wave plan.
type BlastRadiusDependentWave struct {
	PlanID     string   `json:"plan_id"`
	Name       string   `json:"name"`
	WaveNumber int      `json:"wave_number"`
	Status     string   `json:"status"`
	DependsOn  []string `json:"depends_on"`
	BlockedBy  []string `json:"blocked_by"`
	Blocked    bool     `json:"blocked"`
}

// BlastRadiusAlgorithm rolls up open scoped findings by algorithm.
type BlastRadiusAlgorithm struct {
	Algorithm string `json:"algorithm"`
	Findings  int    `json:"findings"`
	Hosts     int    `json:"hosts"`
}

// BlastRadiusMigration describes an in-flight active migration command on a
// host in scope (dry-run transactions are excluded from operational risk).
type BlastRadiusMigration struct {
	CommandID     string    `json:"command_id"`
	HostUUID      string    `json:"host_uuid"`
	TargetService string    `json:"target_service"`
	ConfigPath    string    `json:"config_path"`
	State         int32     `json:"state"`
	StateName     string    `json:"state_name"`
	ChangeTicket  string    `json:"change_ticket,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// BlastRadiusFactor explains one weighted contribution to the risk score.
type BlastRadiusFactor struct {
	Code   string `json:"code"`
	Weight int    `json:"weight"`
	Detail string `json:"detail"`
}

// BlastRadiusPreview is the read-only bulk migration impact preview.
type BlastRadiusPreview struct {
	GeneratedAt        time.Time                  `json:"generated_at"`
	Scope              BlastRadiusScope           `json:"scope"`
	RiskScore          int                        `json:"risk_score"`
	RiskLevel          string                     `json:"risk_level"`
	RiskFactors        []BlastRadiusFactor        `json:"risk_factors"`
	Summary            BlastRadiusSummary         `json:"summary"`
	Hosts              []BlastRadiusHost          `json:"hosts"`
	Waves              []BlastRadiusWave          `json:"waves"`
	DependentWaves     []BlastRadiusDependentWave `json:"dependent_waves"`
	FindingsBySeverity map[string]int             `json:"findings_by_severity"`
	Algorithms         []BlastRadiusAlgorithm     `json:"algorithms"`
	OpenMigrations     []BlastRadiusMigration     `json:"open_migrations"`
	Warnings           []string                   `json:"warnings"`
	Policy             BlastRadiusPolicy          `json:"policy"`
}

// BlastRiskLevel maps a 0-100 score to a display risk level.
func BlastRiskLevel(score int) string {
	switch {
	case score >= 70:
		return "critical"
	case score >= 45:
		return "high"
	case score >= 20:
		return "medium"
	default:
		return "low"
	}
}

func normalizeUniqueIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func migrationStateName(state int32) string {
	switch state {
	case int32(pb.MigrationStatePending):
		return "pending"
	case int32(pb.MigrationStateLocked):
		return "locked"
	case int32(pb.MigrationStateApplying):
		return "applying"
	case int32(pb.MigrationStateValidating):
		return "validating"
	case int32(pb.MigrationStateRollingBack):
		return "rolling_back"
	case int32(pb.MigrationStateSucceeded):
		return "succeeded"
	case int32(pb.MigrationStateFailed):
		return "failed"
	default:
		return "unspecified"
	}
}

func migrationInFlight(state int32) bool {
	switch state {
	case int32(pb.MigrationStatePending), int32(pb.MigrationStateLocked),
		int32(pb.MigrationStateApplying), int32(pb.MigrationStateValidating),
		int32(pb.MigrationStateRollingBack):
		return true
	default:
		return false
	}
}

func findingIsOpen(f store.Finding) bool {
	status := strings.TrimSpace(f.Status)
	return status == "" || strings.EqualFold(status, "open")
}

func findingMatchesAlgorithms(f store.Finding, algorithms []string) bool {
	if len(algorithms) == 0 {
		return true
	}
	alg := strings.ToUpper(strings.TrimSpace(f.Algorithm))
	if alg == "" {
		return false
	}
	for _, want := range algorithms {
		w := strings.ToUpper(strings.TrimSpace(want))
		if w != "" && strings.Contains(alg, w) {
			return true
		}
	}
	return false
}

func windowActive(w store.MitigationWindow, now time.Time) bool {
	return !now.Before(w.StartsAt) && now.Before(w.EndsAt)
}

// ComputeBlastRadius builds a deterministic, read-only impact preview for a
// bulk set of wave plans and/or hosts. It performs no store access and has no
// side effects.
func ComputeBlastRadius(in BlastRadiusInput) (*BlastRadiusPreview, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	requestedHosts := normalizeUniqueIDs(in.Request.HostUUIDs)
	requestedWaves := normalizeUniqueIDs(in.Request.WavePlanIDs)
	if len(requestedHosts) == 0 && len(requestedWaves) == 0 {
		return nil, ErrBlastRadiusEmptyScope
	}
	if len(requestedHosts) > MaxBlastRadiusHosts {
		return nil, ErrBlastRadiusTooManyHosts
	}
	if len(requestedWaves) > MaxBlastRadiusWaves {
		return nil, ErrBlastRadiusTooManyWaves
	}

	planByID := make(map[string]store.WavePlan, len(in.Plans))
	for _, p := range in.Plans {
		planByID[p.PlanID] = p
	}
	requestedWaveSet := make(map[string]bool, len(requestedWaves))
	for _, id := range requestedWaves {
		if _, ok := planByID[id]; !ok {
			return nil, fmt.Errorf("%w: %s", ErrBlastRadiusUnknownPlan, id)
		}
		requestedWaveSet[id] = true
	}

	// Effective algorithm scope: explicit filter wins, otherwise the union of
	// selected wave algorithm targets. Empty means all algorithms.
	explicitAlgorithm := strings.TrimSpace(in.Request.Algorithm)
	var effectiveAlgorithms []string
	if explicitAlgorithm != "" {
		effectiveAlgorithms = []string{explicitAlgorithm}
	} else {
		algSeen := map[string]bool{}
		for _, id := range requestedWaves {
			for _, target := range planByID[id].AlgorithmTargets {
				t := strings.TrimSpace(target)
				if t == "" || algSeen[strings.ToUpper(t)] {
					continue
				}
				algSeen[strings.ToUpper(t)] = true
				effectiveAlgorithms = append(effectiveAlgorithms, t)
			}
		}
		sort.Strings(effectiveAlgorithms)
	}

	// Host scope = requested hosts + selected wave asset_ids.
	candidateHosts := map[string]bool{}
	for _, h := range requestedHosts {
		candidateHosts[h] = true
	}
	selectedHostWaves := map[string][]string{}
	for _, id := range requestedWaves {
		plan := planByID[id]
		seen := map[string]bool{}
		for _, raw := range plan.AssetIDs {
			h := strings.TrimSpace(raw)
			if h == "" {
				continue
			}
			candidateHosts[h] = true
			if !seen[h] {
				seen[h] = true
				selectedHostWaves[h] = append(selectedHostWaves[h], id)
			}
		}
	}
	candidateList := make([]string, 0, len(candidateHosts))
	for h := range candidateHosts {
		candidateList = append(candidateList, h)
	}
	sort.Strings(candidateList)

	assetByHost := make(map[string]store.Asset, len(in.Assets))
	for _, a := range in.Assets {
		assetByHost[a.HostUUID] = a
	}
	resolvedHosts := make([]string, 0, len(candidateList))
	missingHosts := []string{}
	resolvedSet := map[string]bool{}
	for _, h := range candidateList {
		if _, ok := assetByHost[h]; ok {
			resolvedHosts = append(resolvedHosts, h)
			resolvedSet[h] = true
		} else {
			missingHosts = append(missingHosts, h)
		}
	}

	preview := &BlastRadiusPreview{
		GeneratedAt: now.UTC(),
		Scope: BlastRadiusScope{
			RequestedHostUUIDs:   requestedHosts,
			RequestedWavePlanIDs: requestedWaves,
			ResolvedHostUUIDs:    resolvedHosts,
			MissingHostUUIDs:     missingHosts,
			Algorithm:            explicitAlgorithm,
			EffectiveAlgorithms:  nonNilSlice(effectiveAlgorithms),
		},
		RiskFactors:        []BlastRadiusFactor{},
		Hosts:              []BlastRadiusHost{},
		Waves:              []BlastRadiusWave{},
		DependentWaves:     []BlastRadiusDependentWave{},
		FindingsBySeverity: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
		Algorithms:         []BlastRadiusAlgorithm{},
		OpenMigrations:     []BlastRadiusMigration{},
		Warnings:           []string{},
	}

	// Selected waves sorted by wave number then plan id.
	selectedWaves := make([]store.WavePlan, 0, len(requestedWaves))
	for _, id := range requestedWaves {
		selectedWaves = append(selectedWaves, planByID[id])
	}
	sort.Slice(selectedWaves, func(i, j int) bool {
		if selectedWaves[i].WaveNumber != selectedWaves[j].WaveNumber {
			return selectedWaves[i].WaveNumber < selectedWaves[j].WaveNumber
		}
		return selectedWaves[i].PlanID < selectedWaves[j].PlanID
	})
	for _, p := range selectedWaves {
		preview.Waves = append(preview.Waves, BlastRadiusWave{
			PlanID:           p.PlanID,
			Name:             p.Name,
			WaveNumber:       p.WaveNumber,
			Status:           p.Status,
			AssetIDs:         nonNilSlice(append([]string(nil), p.AssetIDs...)),
			AlgorithmTargets: nonNilSlice(append([]string(nil), p.AlgorithmTargets...)),
		})
	}

	// Host rows.
	hostRows := make(map[string]*BlastRadiusHost, len(resolvedHosts))
	for _, h := range resolvedHosts {
		asset := assetByHost[h]
		meta := in.Metadata[h]
		if meta == nil {
			meta = store.DefaultAssetMetadata(h)
		}
		criticality := strings.ToLower(strings.TrimSpace(meta.Criticality))
		if criticality == "" {
			criticality = "medium"
		}
		lifecycle := strings.ToLower(strings.TrimSpace(meta.LifecycleStatus))
		if lifecycle == "" {
			lifecycle = "active"
		}
		hostname := asset.Hostname
		if hostname == "" {
			hostname = meta.Hostname
		}
		waves := append([]string(nil), selectedHostWaves[h]...)
		sort.Strings(waves)
		tags := append([]string(nil), meta.Tags...)
		if tags == nil {
			tags = []string{}
		}
		hostRows[h] = &BlastRadiusHost{
			HostUUID:        h,
			Hostname:        hostname,
			Criticality:     criticality,
			Owner:           meta.Owner,
			BusinessService: meta.BusinessService,
			Tags:            tags,
			LifecycleStatus: lifecycle,
			Decommissioned:  lifecycle == "decommissioned",
			WavePlanIDs:     waves,
		}
	}

	// Findings rollup (open findings on resolved hosts matching algorithm scope).
	algRollup := map[string]*BlastRadiusAlgorithm{}
	algHosts := map[string]map[string]bool{}
	for _, f := range in.Findings {
		if !resolvedSet[f.HostUUID] || !findingIsOpen(f) || !findingMatchesAlgorithms(f, effectiveAlgorithms) {
			continue
		}
		preview.Summary.OpenFindings++
		host := hostRows[f.HostUUID]
		host.OpenFindings++
		switch {
		case f.Severity >= int32(pb.RiskSeverityCritical):
			preview.Summary.CriticalFindings++
			preview.FindingsBySeverity["critical"]++
			host.CriticalFindings++
		case f.Severity == int32(pb.RiskSeverityHigh):
			preview.Summary.HighFindings++
			preview.FindingsBySeverity["high"]++
			host.HighFindings++
		case f.Severity == int32(pb.RiskSeverityMedium):
			preview.Summary.MediumFindings++
			preview.FindingsBySeverity["medium"]++
		case f.Severity == int32(pb.RiskSeverityLow):
			preview.Summary.LowFindings++
			preview.FindingsBySeverity["low"]++
		default:
			preview.Summary.InfoFindings++
			preview.FindingsBySeverity["info"]++
		}
		alg := strings.TrimSpace(f.Algorithm)
		if alg == "" {
			alg = "unspecified"
		}
		entry, ok := algRollup[alg]
		if !ok {
			entry = &BlastRadiusAlgorithm{Algorithm: alg}
			algRollup[alg] = entry
			algHosts[alg] = map[string]bool{}
		}
		entry.Findings++
		algHosts[alg][f.HostUUID] = true
	}
	for alg, entry := range algRollup {
		entry.Hosts = len(algHosts[alg])
		preview.Algorithms = append(preview.Algorithms, *entry)
	}
	sort.Slice(preview.Algorithms, func(i, j int) bool {
		if preview.Algorithms[i].Findings != preview.Algorithms[j].Findings {
			return preview.Algorithms[i].Findings > preview.Algorithms[j].Findings
		}
		return preview.Algorithms[i].Algorithm < preview.Algorithms[j].Algorithm
	})
	preview.Summary.Algorithms = len(preview.Algorithms)

	// Active (non-dry-run) migration rollup on resolved hosts.
	for _, m := range in.Migrations {
		if m.DryRun || !resolvedSet[m.HostUUID] {
			continue
		}
		if migrationInFlight(m.State) {
			preview.Summary.OpenMigrations++
			hostRows[m.HostUUID].OpenMigrations++
			preview.OpenMigrations = append(preview.OpenMigrations, BlastRadiusMigration{
				CommandID:     m.CommandID,
				HostUUID:      m.HostUUID,
				TargetService: m.TargetService,
				ConfigPath:    m.ConfigPath,
				State:         m.State,
				StateName:     migrationStateName(m.State),
				ChangeTicket:  m.ChangeTicket,
				UpdatedAt:     m.UpdatedAt,
			})
			continue
		}
		switch m.State {
		case int32(pb.MigrationStateFailed):
			preview.Summary.FailedMigrations++
		case int32(pb.MigrationStateSucceeded):
			preview.Summary.SucceededMigrations++
		}
	}
	sort.Slice(preview.OpenMigrations, func(i, j int) bool {
		if !preview.OpenMigrations[i].UpdatedAt.Equal(preview.OpenMigrations[j].UpdatedAt) {
			return preview.OpenMigrations[i].UpdatedAt.After(preview.OpenMigrations[j].UpdatedAt)
		}
		return preview.OpenMigrations[i].CommandID < preview.OpenMigrations[j].CommandID
	})

	// Finalize host rows, summary and warnings factors.
	for _, h := range resolvedHosts {
		row := hostRows[h]
		preview.Hosts = append(preview.Hosts, *row)
		preview.Summary.HostCount++
		if row.Decommissioned {
			preview.Summary.DecommissionedHosts++
		} else {
			preview.Summary.ActiveHosts++
			if row.Criticality == "critical" {
				preview.Summary.CriticalAssets++
			}
		}
	}
	preview.Summary.SelectedWaves = len(preview.Waves)

	// Transitive dependent waves through reverse dependency edges.
	rev := map[string][]string{}
	for _, p := range in.Plans {
		seen := map[string]bool{}
		for _, raw := range p.DependsOn {
			dep := strings.TrimSpace(raw)
			if dep == "" || dep == p.PlanID || seen[dep] {
				continue
			}
			seen[dep] = true
			rev[dep] = append(rev[dep], p.PlanID)
		}
	}
	visited := map[string]bool{}
	queue := make([]string, 0, len(requestedWaves))
	for _, id := range requestedWaves {
		visited[id] = true
		queue = append(queue, id)
	}
	dependentByID := map[string]store.WavePlan{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nextID := range rev[cur] {
			if visited[nextID] {
				continue
			}
			visited[nextID] = true
			p, ok := planByID[nextID]
			if !ok {
				continue
			}
			if !requestedWaveSet[nextID] {
				dependentByID[nextID] = p
			}
			queue = append(queue, nextID)
		}
	}
	dependents := make([]store.WavePlan, 0, len(dependentByID))
	for _, p := range dependentByID {
		dependents = append(dependents, p)
	}
	sort.Slice(dependents, func(i, j int) bool {
		if dependents[i].WaveNumber != dependents[j].WaveNumber {
			return dependents[i].WaveNumber < dependents[j].WaveNumber
		}
		return dependents[i].PlanID < dependents[j].PlanID
	})
	for _, p := range dependents {
		blockers := incompleteDependencies(&p, in.Plans)
		sort.Strings(blockers)
		blocked := p.Status == StatusPlanned && len(blockers) > 0
		preview.DependentWaves = append(preview.DependentWaves, BlastRadiusDependentWave{
			PlanID:     p.PlanID,
			Name:       p.Name,
			WaveNumber: p.WaveNumber,
			Status:     p.Status,
			DependsOn:  nonNilSlice(append([]string(nil), p.DependsOn...)),
			BlockedBy:  nonNilSlice(blockers),
			Blocked:    blocked,
		})
		if blocked {
			preview.Summary.BlockedDependentWaves++
		}
	}
	preview.Summary.DependentWaves = len(preview.DependentWaves)

	// Active mitigation windows at now (half-open [starts_at, ends_at)).
	activeBlackouts := []store.MitigationWindow{}
	maintenanceCount := 0
	for _, w := range in.Windows {
		if !windowActive(w, now) {
			continue
		}
		switch w.Kind {
		case "blackout":
			activeBlackouts = append(activeBlackouts, w)
		case "maintenance":
			maintenanceCount++
		}
	}
	sort.Slice(activeBlackouts, func(i, j int) bool {
		if activeBlackouts[i].Label != activeBlackouts[j].Label {
			return activeBlackouts[i].Label < activeBlackouts[j].Label
		}
		return activeBlackouts[i].WindowID < activeBlackouts[j].WindowID
	})
	preview.Summary.ActiveBlackoutWindows = len(activeBlackouts)
	preview.Summary.ActiveMaintenanceWindows = maintenanceCount

	// Policy gates.
	if in.ApprovalPolicy != nil && in.ApprovalPolicy.RequiredApprovals > 0 {
		preview.Policy.RequiredApprovals = in.ApprovalPolicy.RequiredApprovals
	}
	if preview.Policy.RequiredApprovals > 10 {
		preview.Policy.RequiredApprovals = 10
	}
	if in.Settings != nil {
		preview.Policy.EnforceMaintenanceWindows = in.Settings.EnforceMaintenanceWindows
		preview.Policy.RequireChangeTicket = in.Settings.RequireChangeTicket
	}

	// Weighted risk factors (fixed order, capped at 100).
	addFactor := func(code string, weight int, detail string) {
		if weight > 0 {
			preview.RiskFactors = append(preview.RiskFactors, BlastRadiusFactor{Code: code, Weight: weight, Detail: detail})
		}
	}
	addFactor("critical_findings", min(30, preview.Summary.CriticalFindings*10),
		fmt.Sprintf("%d open critical finding(s) in scope", preview.Summary.CriticalFindings))
	addFactor("high_findings", min(20, preview.Summary.HighFindings*5),
		fmt.Sprintf("%d open high finding(s) in scope", preview.Summary.HighFindings))
	addFactor("medium_findings", min(10, preview.Summary.MediumFindings*2),
		fmt.Sprintf("%d open medium finding(s) in scope", preview.Summary.MediumFindings))
	addFactor("low_findings", min(5, preview.Summary.LowFindings),
		fmt.Sprintf("%d open low finding(s) in scope", preview.Summary.LowFindings))
	addFactor("host_breadth", min(20, preview.Summary.HostCount*2),
		fmt.Sprintf("%d host(s) in scope", preview.Summary.HostCount))
	addFactor("critical_assets", min(15, preview.Summary.CriticalAssets*5),
		fmt.Sprintf("%d active critical asset(s) in scope", preview.Summary.CriticalAssets))
	addFactor("open_migrations", min(10, preview.Summary.OpenMigrations*5),
		fmt.Sprintf("%d active migration command(s) already in progress", preview.Summary.OpenMigrations))
	addFactor("failed_migrations", min(10, preview.Summary.FailedMigrations*2),
		fmt.Sprintf("%d failed active migration transaction(s) in scope", preview.Summary.FailedMigrations))
	addFactor("blocked_dependent_waves", min(10, preview.Summary.BlockedDependentWaves*3),
		fmt.Sprintf("%d planned dependent wave(s) blocked until dependencies complete", preview.Summary.BlockedDependentWaves))
	if len(activeBlackouts) > 0 {
		addFactor("active_blackout", 10, fmt.Sprintf("%d active blackout window(s) block active migrations", len(activeBlackouts)))
	}
	if preview.Policy.EnforceMaintenanceWindows && maintenanceCount == 0 {
		addFactor("outside_maintenance_window", 5, "no active maintenance window while the tenant enforces maintenance windows")
	}
	score := 0
	for _, f := range preview.RiskFactors {
		score += f.Weight
	}
	if score > 100 {
		score = 100
	}
	preview.RiskScore = score
	preview.RiskLevel = BlastRiskLevel(score)

	// Warnings (fixed order).
	if len(missingHosts) > 0 {
		preview.Warnings = append(preview.Warnings, fmt.Sprintf("%d host(s) in scope were not found in this tenant: %s", len(missingHosts), strings.Join(missingHosts, ", ")))
	}
	if preview.Summary.DecommissionedHosts > 0 {
		preview.Warnings = append(preview.Warnings, fmt.Sprintf("%d decommissioned asset(s) in scope", preview.Summary.DecommissionedHosts))
	}
	if preview.Summary.CriticalAssets > 0 {
		preview.Warnings = append(preview.Warnings, fmt.Sprintf("%d active critical asset(s) in scope", preview.Summary.CriticalAssets))
	}
	for _, p := range selectedWaves {
		if p.Status != StatusPlanned && p.Status != StatusActive {
			preview.Warnings = append(preview.Warnings, fmt.Sprintf("selected wave %q has status %s", p.Name, p.Status))
		}
	}
	if preview.Summary.BlockedDependentWaves > 0 {
		preview.Warnings = append(preview.Warnings, fmt.Sprintf("%d planned dependent wave(s) cannot activate until the selected scope completes", preview.Summary.BlockedDependentWaves))
	}
	if preview.Summary.OpenMigrations > 0 {
		preview.Warnings = append(preview.Warnings, fmt.Sprintf("%d active migration command(s) already in progress on scope hosts", preview.Summary.OpenMigrations))
	}
	if preview.Summary.FailedMigrations > 0 {
		preview.Warnings = append(preview.Warnings, fmt.Sprintf("%d failed active migration transaction(s) in scope", preview.Summary.FailedMigrations))
	}
	for _, w := range activeBlackouts {
		preview.Warnings = append(preview.Warnings, fmt.Sprintf("active blackout window %q blocks active migrations until %s", w.Label, w.EndsAt.UTC().Format(time.RFC3339)))
	}
	if preview.Policy.EnforceMaintenanceWindows && maintenanceCount == 0 {
		preview.Warnings = append(preview.Warnings, "tenant requires an active maintenance window for active migrations; none is active now")
	}
	if preview.Policy.RequiredApprovals > 0 {
		preview.Warnings = append(preview.Warnings, fmt.Sprintf("tenant approval policy requires %d distinct admin approval(s) before active commands are delivered", preview.Policy.RequiredApprovals))
	}
	if preview.Policy.RequireChangeTicket {
		preview.Warnings = append(preview.Warnings, "tenant requires an ITSM change ticket (change_ticket) for active migration commands")
	}
	if len(resolvedHosts) == 0 {
		preview.Warnings = append(preview.Warnings, "scope resolves to no hosts in this tenant")
	}

	return preview, nil
}
