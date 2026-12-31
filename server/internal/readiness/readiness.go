// Package readiness implements the canonical, versioned fleet quantum-readiness
// score. It is a pure calculation shared by the store, API and tests.
package readiness

import (
	"fmt"
	"time"
)

const (
	FormulaVersion = "readiness-v2"
	// Defaults documented in GUIDE.md §6/API_REFERENCE.md.
	DefaultCriticalPenalty     = 18
	DefaultHighPenalty         = 8
	DefaultMediumPenalty       = 2
	DefaultLowPenalty          = 1
	DefaultStalledPenalty      = 15
	DefaultRemediationBonusMax = 20
	DefaultGracePeriodDays     = 0
)

// Config is the per-tenant scoring configuration. Penalties and bonus are
// non-negative point weights; GracePeriodDays exempts open findings created
// within the last N days from the penalty.
type Config struct {
	TenantID            string    `json:"tenant_id,omitempty"`
	FormulaVersion      string    `json:"formula_version"`
	CriticalPenalty     int       `json:"critical_penalty"`
	HighPenalty         int       `json:"high_penalty"`
	MediumPenalty       int       `json:"medium_penalty"`
	LowPenalty          int       `json:"low_penalty"`
	StalledPenalty      int       `json:"stalled_penalty"`
	RemediationBonusMax int       `json:"remediation_bonus_max"`
	GracePeriodDays     int       `json:"grace_period_days"`
	UpdatedBy           string    `json:"updated_by,omitempty"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// DefaultConfig returns the canonical readiness-v2 defaults.
func DefaultConfig() Config {
	return Config{
		FormulaVersion:      FormulaVersion,
		CriticalPenalty:     DefaultCriticalPenalty,
		HighPenalty:         DefaultHighPenalty,
		MediumPenalty:       DefaultMediumPenalty,
		LowPenalty:          DefaultLowPenalty,
		StalledPenalty:      DefaultStalledPenalty,
		RemediationBonusMax: DefaultRemediationBonusMax,
		GracePeriodDays:     DefaultGracePeriodDays,
	}
}

// Validate checks configured weights are bounded and the formula version matches.
func Validate(c Config) error {
	if c.FormulaVersion == "" {
		c.FormulaVersion = FormulaVersion
	}
	if c.FormulaVersion != FormulaVersion {
		return fmt.Errorf("unsupported formula_version %q (want %q)", c.FormulaVersion, FormulaVersion)
	}
	weights := map[string]int{
		"critical_penalty":      c.CriticalPenalty,
		"high_penalty":          c.HighPenalty,
		"medium_penalty":        c.MediumPenalty,
		"low_penalty":           c.LowPenalty,
		"stalled_penalty":       c.StalledPenalty,
		"remediation_bonus_max": c.RemediationBonusMax,
	}
	for name, value := range weights {
		if value < 0 || value > 100 {
			return fmt.Errorf("%s must be between 0 and 100", name)
		}
	}
	if c.GracePeriodDays < 0 || c.GracePeriodDays > 365 {
		return fmt.Errorf("grace_period_days must be between 0 and 365")
	}
	return nil
}

// Counts are the inputs to the readiness calculation. *_Open are open findings
// excluding triaged statuses; *_InGrace are the subset of open findings created
// within the tenant grace window. ResolvedFindings counts remediated/accepted_risk.
type Counts struct {
	CriticalOpen     int64
	HighOpen         int64
	MediumOpen       int64
	LowOpen          int64
	CriticalInGrace  int64
	HighInGrace      int64
	MediumInGrace    int64
	LowInGrace       int64
	StalledAgents    int64
	TotalFindings    int64
	ResolvedFindings int64
}

// Result is the computed score plus the explainable breakdown returned by /api/overview.
type Result struct {
	Score     int
	Breakdown map[string]int
}

// Compute evaluates the versioned formula: 100 minus eligible open-finding and
// stalled-agent penalties plus a capped remediation-progress bonus, clamped 0..100.
func Compute(cfg Config, counts Counts) Result {
	if cfg.FormulaVersion == "" {
		cfg = DefaultConfig()
	}
	elig := func(open, grace int64) int64 {
		if grace > open {
			return 0
		}
		if grace < 0 {
			grace = 0
		}
		return open - grace
	}
	critEligible := elig(counts.CriticalOpen, counts.CriticalInGrace)
	highEligible := elig(counts.HighOpen, counts.HighInGrace)
	medEligible := elig(counts.MediumOpen, counts.MediumInGrace)
	lowEligible := elig(counts.LowOpen, counts.LowInGrace)

	penaltyFindings := int(critEligible)*cfg.CriticalPenalty +
		int(highEligible)*cfg.HighPenalty +
		int(medEligible)*cfg.MediumPenalty +
		int(lowEligible)*cfg.LowPenalty
	penaltyStalled := int(counts.StalledAgents) * cfg.StalledPenalty
	bonus := 0
	if counts.TotalFindings > 0 && cfg.RemediationBonusMax > 0 {
		rate := float64(counts.ResolvedFindings) / float64(counts.TotalFindings)
		bonus = int(rate * float64(cfg.RemediationBonusMax))
	}
	score := 100 - penaltyFindings - penaltyStalled + bonus
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	graceExcluded := counts.CriticalInGrace + counts.HighInGrace + counts.MediumInGrace + counts.LowInGrace
	return Result{
		Score: score,
		Breakdown: map[string]int{
			"formula_version":       2,
			"critical_open":         int(counts.CriticalOpen),
			"high_open":             int(counts.HighOpen),
			"medium_open":           int(counts.MediumOpen),
			"low_open":              int(counts.LowOpen),
			"grace_excluded":        int(graceExcluded),
			"stalled_agents":        int(counts.StalledAgents),
			"penalty_from_findings": penaltyFindings,
			"penalty_from_stalled":  penaltyStalled,
			"remediation_bonus":     bonus,
			"total_score":           score,
		},
	}
}
