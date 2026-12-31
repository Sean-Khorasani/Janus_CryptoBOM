package readiness

import "testing"

func TestComputeLifecycleAwareAndExplainable(t *testing.T) {
	cfg := DefaultConfig()
	if err := Validate(cfg); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}

	// Clean fleet scores 100.
	if res := Compute(cfg, Counts{}); res.Score != 100 || res.Breakdown["total_score"] != 100 {
		t.Fatalf("clean fleet = %+v", res)
	}

	// Open critical/high/medium/low findings each carry their configured weight.
	res := Compute(cfg, Counts{CriticalOpen: 1, HighOpen: 2, MediumOpen: 3, LowOpen: 4, StalledAgents: 1, TotalFindings: 10})
	wantPenalty := 18 + 2*8 + 3*2 + 4*1
	if res.Breakdown["penalty_from_findings"] != wantPenalty || res.Breakdown["penalty_from_stalled"] != 15 {
		t.Fatalf("breakdown = %+v", res.Breakdown)
	}
	if res.Score != 100-wantPenalty-15 {
		t.Fatalf("score = %d, breakdown=%+v", res.Score, res.Breakdown)
	}

	// All findings triaged (all resolved): no penalty and score 100.
	res = Compute(cfg, Counts{TotalFindings: 10, ResolvedFindings: 10})
	if res.Score != 100 || res.Breakdown["penalty_from_findings"] != 0 {
		t.Fatalf("all triaged = %+v", res)
	}
	// Partial remediation contributes the capped bonus only.
	res = Compute(cfg, Counts{TotalFindings: 2, ResolvedFindings: 1})
	if res.Breakdown["remediation_bonus"] != 10 || res.Score != 100 {
		t.Fatalf("remediation bonus = %+v", res)
	}

	// Grace period excludes recent findings from the penalty and reports the count.
	graceCfg := cfg
	graceCfg.GracePeriodDays = 7
	res = Compute(graceCfg, Counts{CriticalOpen: 2, CriticalInGrace: 1, HighOpen: 1, MediumOpen: 2, MediumInGrace: 2})
	if res.Breakdown["grace_excluded"] != 3 || res.Breakdown["penalty_from_findings"] != 18+8 {
		t.Fatalf("grace breakdown = %+v", res.Breakdown)
	}

	// Custom weights and clamping.
	custom := cfg
	custom.CriticalPenalty = 100
	custom.LowPenalty = 0
	res = Compute(custom, Counts{CriticalOpen: 2, LowOpen: 5})
	if res.Score != 0 || res.Breakdown["penalty_from_findings"] != 200 {
		t.Fatalf("clamped score = %+v", res)
	}
}

func TestValidateRejectsOutOfRange(t *testing.T) {
	cases := []Config{
		{FormulaVersion: "v1"},
		{FormulaVersion: FormulaVersion, CriticalPenalty: -1},
		{FormulaVersion: FormulaVersion, HighPenalty: 101},
		{FormulaVersion: FormulaVersion, GracePeriodDays: 366},
	}
	for i, c := range cases {
		if err := Validate(c); err == nil {
			t.Errorf("case %d: expected validation error for %+v", i, c)
		}
	}
	if err := Validate(DefaultConfig()); err != nil {
		t.Fatalf("default should validate: %v", err)
	}
}
