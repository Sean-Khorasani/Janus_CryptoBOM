package crisis

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/agentcfg"
	"github.com/janus-cbom/janus/server/internal/recipes"
)

func isOpenFinding(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	return s == "" || s == "open"
}

func normalizeCriticality(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "medium"
	}
}

func criticalityRank(value string) int {
	switch normalizeCriticality(value) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func criticalityWeight(value string) int {
	switch normalizeCriticality(value) {
	case "critical":
		return 40
	case "high":
		return 30
	case "medium":
		return 20
	default:
		return 10
	}
}

func severityWeight(severity int) int {
	switch {
	case severity >= 5:
		return 35
	case severity == 4:
		return 25
	case severity == 3:
		return 15
	case severity == 2:
		return 8
	default:
		return 3
	}
}

func migrationInFlight(state int) bool {
	return state >= 1 && state <= 5
}

func serviceName(meta MetadataInput) string {
	if svc := strings.TrimSpace(meta.BusinessService); svc != "" {
		return svc
	}
	return "Unassigned"
}

// StripAssetRefLine removes a trailing ":<line>" suffix from a finding asset_ref.
func StripAssetRefLine(ref string) string {
	ref = strings.TrimSpace(ref)
	i := strings.LastIndexByte(ref, ':')
	if i <= 0 || i == len(ref)-1 {
		return ref
	}
	for _, r := range ref[i+1:] {
		if r < '0' || r > '9' {
			return ref
		}
	}
	return ref[:i]
}

func deriveService(configPath string) string {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(configPath), "\\", "/"))
	if p == "" {
		return ""
	}
	base := path.Base(p)
	switch {
	case strings.Contains(p, "schannel") || strings.Contains(p, "securityproviders/control"):
		return "windows-schannel-policy"
	case strings.Contains(p, "currentuser/root") || strings.Contains(p, "localmachine/root") || strings.Contains(p, "trust store"):
		return "windows-trust-store"
	case base == "sshd_config" || base == "ssh_config" || strings.Contains(p, "/ssh/"):
		return "ssh"
	case strings.Contains(base, "nginx") || strings.Contains(p, "/nginx/"):
		return "nginx"
	case strings.Contains(base, "apache") || strings.Contains(base, "httpd") || strings.Contains(p, "/apache2/"):
		return "apache"
	default:
		return ""
	}
}

func recommendedSteps(automation, service, owner, hostUUID, findingID, assetRef, algorithm, target, configPath, suggestionID string) []string {
	assignee := strings.TrimSpace(owner)
	if assignee == "" {
		assignee = "unassigned"
	}
	switch automation {
	case AutomationAuto:
		return []string{
			fmt.Sprintf("Confirm approved suggestion %s targets %s (%s)", suggestionID, configPath, service),
			"Queue a dry-run signed migration command and verify the agent-validated patch plan",
			"Execute the active command in an allowed change window (approval, change-ticket and step-up gates apply)",
			fmt.Sprintf("Verify %s no longer exposes %s and close finding %s; roll back if verification fails", hostUUID, algorithm, findingID),
		}
	case AutomationAssisted:
		return []string{
			fmt.Sprintf("Generate and validate a remediation suggestion for %s (%s)", assetRef, target),
			"Have a second human reviewer approve the validated suggestion",
			"Apply via agent (dry-run then active) with a distinct executor; verify and close the finding",
		}
	default:
		return []string{
			fmt.Sprintf("Assign to service owner %q for %s and schedule the change", assignee, service),
			fmt.Sprintf("Replace %s with %s in %s", algorithm, target, assetRef),
			"Implement the code/config/vendor change, add regression coverage and deploy through the normal change process",
			fmt.Sprintf("Re-scan %s, verify finding %s is closed and update this action status", hostUUID, findingID),
		}
	}
}

func latestSuggestions(suggestions []SuggestionInput) map[string]SuggestionInput {
	out := make(map[string]SuggestionInput)
	for _, s := range suggestions {
		if s.FindingID == "" {
			continue
		}
		existing, ok := out[s.FindingID]
		if !ok || s.CreatedAt.After(existing.CreatedAt) ||
			(s.CreatedAt.Equal(existing.CreatedAt) && s.SuggestionID > existing.SuggestionID) {
			out[s.FindingID] = s
		}
	}
	return out
}

func classifyAutomation(finding FindingInput, suggestion *SuggestionInput, configPath string) (automation, reason, suggestionID string, recipe *recipes.Plan) {
	if plan, ok := recipes.Match(recipes.Finding{
		AssetRef: finding.AssetRef, ConfigPath: configPath, Service: deriveService(configPath),
		Algorithm: finding.Algorithm, PolicyRuleID: finding.PolicyRuleID, Title: finding.Title,
	}); ok {
		return AutomationAuto, fmt.Sprintf("deterministic recipe %s v%d (%s): %s", plan.RecipeID, plan.Version, plan.Title, plan.Summary), "", &plan
	}
	if suggestion != nil {
		suggestionID = suggestion.SuggestionID
		if strings.EqualFold(suggestion.ReviewDecision, "rejected") {
			return AutomationManual, "latest remediation suggestion was rejected by review", suggestionID, nil
		}
		if !strings.EqualFold(suggestion.ValidationStatus, "passed") || strings.TrimSpace(suggestion.CandidatePatch) == "" {
			return AutomationManual, "latest remediation suggestion has no validated patch", suggestionID, nil
		}
		target, ok, why := agentcfg.WillApplyPatch(suggestion.CandidatePatch)
		if !ok {
			return AutomationManual, "candidate patch target is not agent-mutable: " + why, suggestionID, nil
		}
		if strings.EqualFold(suggestion.ReviewDecision, "approved") && strings.TrimSpace(suggestion.ReviewedBy) != "" {
			return AutomationAuto, "approved validated suggestion ready for signed agent migration command (target " + target + ")", suggestionID, nil
		}
		return AutomationAssisted, "validated suggestion awaiting human approval (target " + target + ")", suggestionID, nil
	}
	if configPath != "" {
		if ok, _ := agentcfg.WillApplyPath(configPath); ok {
			return AutomationAssisted, "agent-mutable config file; generate and approve a validated remediation suggestion", "", nil
		}
	}
	return AutomationManual, "not an agent-mutable config file; requires manual code/config/vendor change", "", nil
}

// Assess builds the prioritized crisis assessment and action plan.
func Assess(scenario Scenario, in Input, now time.Time) Assessment {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	scenario = cloneScenario(scenario)

	metaByHost := make(map[string]MetadataInput, len(in.Metadata))
	for _, m := range in.Metadata {
		metaByHost[m.HostUUID] = m
	}
	assetHosts := make(map[string]AssetInput, len(in.Assets))
	for _, a := range in.Assets {
		assetHosts[a.HostUUID] = a
	}
	inFlightByHost := make(map[string]int)
	for _, m := range in.Migrations {
		if !m.DryRun && migrationInFlight(m.State) {
			inFlightByHost[m.HostUUID]++
		}
	}

	// Active asset counts per business service.
	assetsTotal := 0
	serviceAssetsTotal := map[string]int{}
	serviceInFlight := map[string]int{}
	for _, a := range in.Assets {
		meta, ok := metaByHost[a.HostUUID]
		if !ok {
			meta = MetadataInput{HostUUID: a.HostUUID}
		}
		if strings.EqualFold(strings.TrimSpace(meta.LifecycleStatus), "decommissioned") {
			continue
		}
		svc := serviceName(meta)
		assetsTotal++
		serviceAssetsTotal[svc]++
		serviceInFlight[svc] += inFlightByHost[a.HostUUID]
	}

	suggestions := latestSuggestions(in.Suggestions)
	decommissionedAffected := map[string]bool{}
	actions := make([]Action, 0)
	affectedHosts := map[string]bool{}

	for _, f := range in.Findings {
		if !isOpenFinding(f.Status) || !MatchAlgorithm(f.Algorithm, scenario) {
			continue
		}
		meta, ok := metaByHost[f.HostUUID]
		if !ok {
			meta = MetadataInput{HostUUID: f.HostUUID}
		}
		if strings.EqualFold(strings.TrimSpace(meta.LifecycleStatus), "decommissioned") {
			decommissionedAffected[f.HostUUID] = true
			continue
		}
		hostname := ""
		if a, ok := assetHosts[f.HostUUID]; ok {
			hostname = strings.TrimSpace(a.Hostname)
		}
		if hostname == "" {
			hostname = strings.TrimSpace(f.Hostname)
		}
		if hostname == "" {
			hostname = f.HostUUID
		}
		svc := serviceName(meta)
		crit := normalizeCriticality(meta.Criticality)
		configPath := StripAssetRefLine(f.AssetRef)
		serviceLabel := deriveService(configPath)

		var sugPtr *SuggestionInput
		if sug, ok := suggestions[f.FindingID]; ok {
			cp := sug
			sugPtr = &cp
		}
		automation, reason, suggestionID, recipe := classifyAutomation(f, sugPtr, configPath)
		target := ReplacementForAlgorithm(f.Algorithm, scenario)
		serviceLabelForAction := serviceLabel
		if recipe != nil {
			configPath = recipe.ConfigPath
			serviceLabelForAction = recipe.Service
		}

		factors := []PriorityFactor{
			{Code: "business_criticality", Points: criticalityWeight(crit),
				Detail: fmt.Sprintf("business service %q criticality %s", svc, crit)},
			{Code: "finding_severity", Points: severityWeight(f.Severity),
				Detail: fmt.Sprintf("finding severity %s", SeverityLabel(f.Severity))},
		}
		score := criticalityWeight(crit) + severityWeight(f.Severity)
		if f.Confidence > 0 {
			pts := int(math.Round(f.Confidence * 5))
			if pts > 5 {
				pts = 5
			}
			if pts > 0 {
				factors = append(factors, PriorityFactor{Code: "finding_confidence", Points: pts,
					Detail: fmt.Sprintf("finding confidence %.2f", f.Confidence)})
				score += pts
			}
		}
		if score > 100 {
			score = 100
		}
		level := PriorityLevelForScore(score)
		profile := strings.TrimSpace(f.MigrationProfile)
		if profile == "" {
			profile = scenario.RecommendedProfile
		}
		steps := recommendedSteps(automation, svc, meta.Owner, f.HostUUID, f.FindingID, f.AssetRef, f.Algorithm, target, configPath, suggestionID)
		if recipe != nil {
			steps = []string{
				fmt.Sprintf("Run deterministic recipe %s v%d (%s) via signed migration command (dry-run first; active requires step-up and tenant gates)", recipe.RecipeID, recipe.Version, recipe.Title),
				"Agent backs up the config, applies the recipe, validates and reloads the service; rollback restores the backup on failure",
				fmt.Sprintf("Verify %s no longer exposes %s and close finding %s; re-scan to confirm", f.HostUUID, f.Algorithm, f.FindingID),
			}
		}
		action := Action{
			FindingID:        f.FindingID,
			HostUUID:         f.HostUUID,
			Hostname:         hostname,
			BusinessService:  svc,
			Owner:            strings.TrimSpace(meta.Owner),
			Criticality:      crit,
			Title:            f.Title,
			Algorithm:        f.Algorithm,
			TargetAlgorithm:  target,
			Severity:         f.Severity,
			AssetRef:         f.AssetRef,
			ConfigPath:       configPath,
			Service:          serviceLabelForAction,
			MigrationProfile: profile,
			Automation:       automation,
			AutomationReason: reason,
			SuggestionID:     suggestionID,
			PriorityScore:    score,
			PriorityLevel:    level,
			PriorityLabel:    PriorityLabelForLevel(level),
			PriorityFactors:  factors,
			RecommendedSteps: steps,
			Status:           ActionStatusOpen,
		}
		if recipe != nil {
			action.RecipeID = recipe.RecipeID
			action.RecipeVersion = recipe.Version
			action.RecipeTitle = recipe.Title
			action.RecipeSummary = recipe.Summary
			action.RecipePayload = json.RawMessage(recipe.Payload)
		}
		actions = append(actions, action)
		affectedHosts[f.HostUUID] = true
	}

	sort.Slice(actions, func(i, j int) bool {
		if actions[i].PriorityScore != actions[j].PriorityScore {
			return actions[i].PriorityScore > actions[j].PriorityScore
		}
		if actions[i].Severity != actions[j].Severity {
			return actions[i].Severity > actions[j].Severity
		}
		if actions[i].HostUUID != actions[j].HostUUID {
			return actions[i].HostUUID < actions[j].HostUUID
		}
		return actions[i].FindingID < actions[j].FindingID
	})
	summary := Summary{
		AssetsTotal:            assetsTotal,
		AssetsAffected:         len(affectedHosts),
		DecommissionedExcluded: len(decommissionedAffected),
		OpenFindings:           len(actions),
		AutoActions:            0,
		PriorityCounts:         map[string]int{"P0": 0, "P1": 0, "P2": 0, "P3": 0},
	}
	for i := range actions {
		a := &actions[i]
		a.PriorityRank = i + 1
		summary.OpenFindings = len(actions)
		switch SeverityLabel(a.Severity) {
		case "critical":
			summary.CriticalFindings++
		case "high":
			summary.HighFindings++
		case "medium":
			summary.MediumFindings++
		case "low":
			summary.LowFindings++
		default:
			summary.InfoFindings++
		}
		switch a.Automation {
		case AutomationAuto:
			summary.AutoActions++
		case AutomationAssisted:
			summary.AssistedActions++
		default:
			summary.ManualActions++
		}
		summary.PriorityCounts[a.PriorityLevel]++
	}
	if len(actions) > 0 {
		summary.TopPriorityLevel = actions[0].PriorityLevel
	}
	for host := range affectedHosts {
		summary.InFlightMigrations += inFlightByHost[host]
	}

	// Business service rollup.
	type svcAgg struct {
		service      string
		maxScore     int
		criticality  string
		owners       map[string]bool
		affectedHost map[string]bool
		open         int
		critical     int
		high         int
		medium       int
		low          int
		auto         int
		assisted     int
		manual       int
	}
	aggs := map[string]*svcAgg{}
	for _, a := range actions {
		agg, ok := aggs[a.BusinessService]
		if !ok {
			agg = &svcAgg{service: a.BusinessService, criticality: a.Criticality, owners: map[string]bool{}, affectedHost: map[string]bool{}}
			aggs[a.BusinessService] = agg
		}
		if a.PriorityScore > agg.maxScore {
			agg.maxScore = a.PriorityScore
		}
		if criticalityRank(a.Criticality) > criticalityRank(agg.criticality) {
			agg.criticality = a.Criticality
		}
		if a.Owner != "" {
			agg.owners[a.Owner] = true
		}
		agg.affectedHost[a.HostUUID] = true
		agg.open++
		switch SeverityLabel(a.Severity) {
		case "critical":
			agg.critical++
		case "high":
			agg.high++
		case "medium":
			agg.medium++
		case "low":
			agg.low++
		}
		switch a.Automation {
		case AutomationAuto:
			agg.auto++
		case AutomationAssisted:
			agg.assisted++
		default:
			agg.manual++
		}
	}
	services := make([]BusinessService, 0, len(aggs))
	for _, agg := range aggs {
		score := agg.maxScore + minInt(10, maxInt(0, (len(agg.affectedHost)-1)*2))
		if score > 100 {
			score = 100
		}
		owners := make([]string, 0, len(agg.owners))
		for owner := range agg.owners {
			owners = append(owners, owner)
		}
		sort.Strings(owners)
		level := PriorityLevelForScore(score)
		services = append(services, BusinessService{
			BusinessService:    agg.service,
			PriorityScore:      score,
			PriorityLevel:      level,
			Criticality:        normalizeCriticality(agg.criticality),
			Owners:             owners,
			AssetsTotal:        serviceAssetsTotal[agg.service],
			AssetsAffected:     len(agg.affectedHost),
			OpenFindings:       agg.open,
			CriticalFindings:   agg.critical,
			HighFindings:       agg.high,
			MediumFindings:     agg.medium,
			LowFindings:        agg.low,
			AutoActions:        agg.auto,
			AssistedActions:    agg.assisted,
			ManualActions:      agg.manual,
			InFlightMigrations: serviceInFlight[agg.service],
		})
	}
	sort.Slice(services, func(i, j int) bool {
		if services[i].PriorityScore != services[j].PriorityScore {
			return services[i].PriorityScore > services[j].PriorityScore
		}
		if services[i].OpenFindings != services[j].OpenFindings {
			return services[i].OpenFindings > services[j].OpenFindings
		}
		return services[i].BusinessService < services[j].BusinessService
	})
	for i := range services {
		services[i].PriorityRank = i + 1
	}
	summary.BusinessServicesAffected = len(services)

	return Assessment{
		SchemaVersion:    SchemaVersion,
		GeneratedAt:      now,
		Scenario:         scenario,
		Summary:          summary,
		BusinessServices: services,
		Actions:          actions,
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
