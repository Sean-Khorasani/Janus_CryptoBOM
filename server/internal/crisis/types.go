package crisis

import (
	"encoding/json"
	"time"
)

// Input records are the minimal tenant-scoped data needed by Assess.
type AssetInput struct {
	HostUUID string
	Hostname string
}

type MetadataInput struct {
	HostUUID        string
	Owner           string
	BusinessService string
	Criticality     string
	LifecycleStatus string
	Tags            []string
}

type FindingInput struct {
	FindingID        string
	HostUUID         string
	Hostname         string
	Severity         int
	Title            string
	Description      string
	AssetRef         string
	Algorithm        string
	PolicyRuleID     string
	MigrationProfile string
	Status           string
	Confidence       float64
}

type SuggestionInput struct {
	SuggestionID       string
	FindingID          string
	RecommendationType string
	TargetAlgorithm    string
	CandidatePatch     string
	ValidationStatus   string
	ValidationDetail   string
	ReviewDecision     string
	ReviewedBy         string
	CreatedAt          time.Time
}

type MigrationInput struct {
	CommandID     string
	HostUUID      string
	TargetService string
	State         int
	DryRun        bool
}

// Input bundles the tenant snapshot used for assessment.
type Input struct {
	Assets      []AssetInput
	Metadata    []MetadataInput
	Findings    []FindingInput
	Suggestions []SuggestionInput
	Migrations  []MigrationInput
}

// PriorityFactor explains one contribution to an action's priority score.
type PriorityFactor struct {
	Code   string `json:"code"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// Action is one prioritized, actionable remediation item for a matched finding.
type Action struct {
	ActionID         string           `json:"action_id,omitempty"`
	FindingID        string           `json:"finding_id"`
	HostUUID         string           `json:"host_uuid"`
	Hostname         string           `json:"hostname,omitempty"`
	BusinessService  string           `json:"business_service"`
	Owner            string           `json:"owner,omitempty"`
	Criticality      string           `json:"criticality"`
	Title            string           `json:"title"`
	Algorithm        string           `json:"algorithm,omitempty"`
	TargetAlgorithm  string           `json:"target_algorithm"`
	Severity         int              `json:"severity"`
	AssetRef         string           `json:"asset_ref,omitempty"`
	ConfigPath       string           `json:"config_path,omitempty"`
	Service          string           `json:"service,omitempty"`
	MigrationProfile string           `json:"migration_profile,omitempty"`
	Automation       string           `json:"automation"`
	AutomationReason string           `json:"automation_reason"`
	SuggestionID     string           `json:"suggestion_id,omitempty"`
	RecipeID         string           `json:"recipe_id,omitempty"`
	RecipeVersion    int              `json:"recipe_version,omitempty"`
	RecipeTitle      string           `json:"recipe_title,omitempty"`
	RecipeSummary    string           `json:"recipe_summary,omitempty"`
	RecipePayload    json.RawMessage  `json:"recipe_payload,omitempty"`
	PriorityScore    int              `json:"priority_score"`
	PriorityRank     int              `json:"priority_rank"`
	PriorityLevel    string           `json:"priority_level"`
	PriorityLabel    string           `json:"priority_label"`
	PriorityFactors  []PriorityFactor `json:"priority_factors"`
	RecommendedSteps []string         `json:"recommended_steps"`
	Status           string           `json:"status"`
	CommandID        string           `json:"command_id,omitempty"`
	CaseID           string           `json:"case_id,omitempty"`
	LastError        string           `json:"last_error,omitempty"`
	VerifiedAt       *time.Time       `json:"verified_at,omitempty"`
	VerifiedBy       string           `json:"verified_by,omitempty"`
	VerificationNote string           `json:"verification_note,omitempty"`
	SLAHours         int              `json:"sla_hours,omitempty"`
	SLADueAt         *time.Time       `json:"sla_due_at,omitempty"`
	SLABreached      bool             `json:"sla_breached"`
	CreatedAt        time.Time        `json:"created_at,omitempty"`
	UpdatedAt        time.Time        `json:"updated_at,omitempty"`
}

// BusinessService aggregates exposure for one business service.
type BusinessService struct {
	BusinessService    string   `json:"business_service"`
	PriorityRank       int      `json:"priority_rank"`
	PriorityScore      int      `json:"priority_score"`
	PriorityLevel      string   `json:"priority_level"`
	Criticality        string   `json:"criticality"`
	Owners             []string `json:"owners"`
	AssetsTotal        int      `json:"assets_total"`
	AssetsAffected     int      `json:"assets_affected"`
	OpenFindings       int      `json:"open_findings"`
	CriticalFindings   int      `json:"critical_findings"`
	HighFindings       int      `json:"high_findings"`
	MediumFindings     int      `json:"medium_findings"`
	LowFindings        int      `json:"low_findings"`
	AutoActions        int      `json:"auto_actions"`
	AssistedActions    int      `json:"assisted_actions"`
	ManualActions      int      `json:"manual_actions"`
	InFlightMigrations int      `json:"in_flight_migrations"`
}

// Summary rolls up the assessment counts.
type Summary struct {
	AssetsTotal              int            `json:"assets_total"`
	AssetsAffected           int            `json:"assets_affected"`
	DecommissionedExcluded   int            `json:"decommissioned_assets_excluded"`
	BusinessServicesAffected int            `json:"business_services_affected"`
	OpenFindings             int            `json:"open_findings"`
	CriticalFindings         int            `json:"critical_findings"`
	HighFindings             int            `json:"high_findings"`
	MediumFindings           int            `json:"medium_findings"`
	LowFindings              int            `json:"low_findings"`
	InfoFindings             int            `json:"info_findings"`
	AutoActions              int            `json:"auto_actions"`
	AssistedActions          int            `json:"assisted_actions"`
	ManualActions            int            `json:"manual_actions"`
	PriorityCounts           map[string]int `json:"priority_counts"`
	InFlightMigrations       int            `json:"in_flight_migrations"`
	TopPriorityLevel         string         `json:"top_priority_level"`
}

// Assessment is the read-only, human- and machine-readable crisis exposure view.
type Assessment struct {
	SchemaVersion    string            `json:"schema_version"`
	GeneratedAt      time.Time         `json:"generated_at"`
	Scenario         Scenario          `json:"scenario"`
	Summary          Summary           `json:"summary"`
	BusinessServices []BusinessService `json:"business_services"`
	Actions          []Action          `json:"actions"`
}

// PlanProgress tracks action execution state for a persisted plan.
type PlanProgress struct {
	Open            int `json:"open"`
	InProgress      int `json:"in_progress"`
	Blocked         int `json:"blocked"`
	Done            int `json:"done"`
	Dismissed       int `json:"dismissed"`
	AutoWithCommand int `json:"auto_with_command"`
	WithCase        int `json:"with_case"`
	SLABreached     int `json:"sla_breached,omitempty"`
}

// Plan is a persisted crisis response action plan.
type Plan struct {
	PlanID           string            `json:"plan_id"`
	TenantID         string            `json:"tenant_id,omitempty"`
	Title            string            `json:"title"`
	ScenarioID       string            `json:"scenario_id"`
	Severity         string            `json:"severity"`
	Status           string            `json:"status"`
	ChangeTicket     string            `json:"change_ticket,omitempty"`
	CreatedBy        string            `json:"created_by,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
	ResolvedAt       *time.Time        `json:"resolved_at,omitempty"`
	SchemaVersion    string            `json:"schema_version"`
	Scenario         Scenario          `json:"scenario"`
	Summary          Summary           `json:"summary"`
	BusinessServices []BusinessService `json:"business_services"`
	Actions          []Action          `json:"actions"`
	Progress         PlanProgress      `json:"progress"`
	// Crisis containment policy state: when active, the tenant policy profile
	// has been switched to ContainmentPolicyVersion (denying the scenario's
	// affected algorithms) and PreviousPolicyVersion records the pre-crisis
	// profile for revert.
	ContainmentPolicyVersion string     `json:"containment_policy_version,omitempty"`
	PreviousPolicyVersion    string     `json:"previous_policy_version,omitempty"`
	ContainmentActivatedAt   *time.Time `json:"containment_activated_at,omitempty"`
	ContainmentActivatedBy   string     `json:"containment_activated_by,omitempty"`
	// Active traffic blocking rules attached to the plan. They are pushed to
	// tenant agents as a firewall blocklist only while containment is active
	// and the plan is not resolved.
	TrafficBlocks         []TrafficBlock `json:"traffic_blocks"`
	TrafficPolicyVersion  string         `json:"traffic_policy_version,omitempty"`
	TrafficBlockingActive bool           `json:"traffic_blocking_active"`
}

// RefreshTrafficState derives the plan's traffic policy version and effective
// blocking flag from its rule set, containment state and status.
func (p *Plan) RefreshTrafficState() {
	if p == nil {
		return
	}
	if p.TrafficBlocks == nil {
		p.TrafficBlocks = []TrafficBlock{}
	}
	p.TrafficPolicyVersion = TrafficPolicyVersion(p.TrafficBlocks)
	p.TrafficBlockingActive = len(p.TrafficBlocks) > 0 &&
		p.ContainmentPolicyVersion != "" && p.Status != PlanStatusResolved
}

// PriorityLevelForScore maps a 0-100 priority score to P0-P3.
func PriorityLevelForScore(score int) string {
	switch {
	case score >= 75:
		return "P0"
	case score >= 55:
		return "P1"
	case score >= 35:
		return "P2"
	default:
		return "P3"
	}
}

// PriorityLabelForLevel returns the human label for a priority level.
func PriorityLabelForLevel(level string) string {
	switch level {
	case "P0":
		return "immediate"
	case "P1":
		return "high"
	case "P2":
		return "medium"
	default:
		return "low"
	}
}

// SeverityLabel returns the canonical label for a 1-5 risk severity.
func SeverityLabel(severity int) string {
	switch {
	case severity >= 5:
		return "critical"
	case severity == 4:
		return "high"
	case severity == 3:
		return "medium"
	case severity == 2:
		return "low"
	default:
		return "info"
	}
}
