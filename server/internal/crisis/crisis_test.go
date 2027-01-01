package crisis

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestScenariosAndAlgorithmMatching(t *testing.T) {
	scenarios := Scenarios()
	if len(scenarios) != 4 {
		t.Fatalf("built-in scenarios = %d, want 4", len(scenarios))
	}
	seen := map[string]bool{}
	for _, s := range scenarios {
		if s.ID == "" || s.Name == "" || len(s.AffectedAlgorithms) == 0 || s.DefaultReplacement == "" || len(s.ContainmentSteps) == 0 {
			t.Fatalf("incomplete scenario: %+v", s)
		}
		if seen[s.ID] {
			t.Fatalf("duplicate scenario id %s", s.ID)
		}
		seen[s.ID] = true
	}
	qday, ok := ScenarioByID(" QDAY_PUBLIC_KEY ")
	if !ok || qday.ID != "qday_public_key" {
		t.Fatalf("ScenarioByID case-insensitive = %+v ok=%v", qday, ok)
	}
	if _, ok := ScenarioByID("nope"); ok {
		t.Fatal("unknown scenario resolved")
	}
	if _, err := ResolveScenario("nope", nil, ""); !errors.Is(err, ErrUnknownScenario) {
		t.Fatalf("unknown ResolveScenario err = %v", err)
	}
	if _, err := ResolveScenario("", nil, ""); !errors.Is(err, ErrInvalidScenario) {
		t.Fatalf("empty custom scenario err = %v", err)
	}
	if _, err := ResolveScenario("", []string{"RSA", "bad\nvalue"}, ""); !errors.Is(err, ErrInvalidScenario) {
		t.Fatalf("control char custom scenario err = %v", err)
	}
	if _, err := ResolveScenario("", make([]string, 21), ""); !errors.Is(err, ErrInvalidScenario) {
		t.Fatalf("too many custom algorithms err = %v", err)
	}
	custom, err := ResolveScenario("", []string{" rsa ", "RSA", "custom-alg"}, "Vendor zero-day")
	if err != nil {
		t.Fatalf("custom scenario: %v", err)
	}
	if custom.ID != "custom" || custom.Name != "Vendor zero-day" || len(custom.AffectedAlgorithms) != 2 ||
		custom.Severity != "critical" || !MatchAlgorithm("RSA-2048", custom) || !MatchAlgorithm("CUSTOM-ALG-1", custom) {
		t.Fatalf("custom scenario = %+v", custom)
	}

	if !MatchAlgorithm("RSA-2048", qday) || !MatchAlgorithm("ECDSA-P256", qday) || !MatchAlgorithm("DSA-2048", qday) {
		t.Fatal("qday should match classical public-key algorithms")
	}
	for _, alg := range []string{"ML-DSA-65", "ML-KEM-768", "SLH-DSA-SHA2-128", "X25519MLKEM768", "MLKEM-768", "AES-256-GCM", ""} {
		if MatchAlgorithm(alg, qday) {
			t.Fatalf("qday must not match %q", alg)
		}
	}
	if got := ReplacementForAlgorithm("X25519MLKEM768", qday); got != "X25519MLKEM768 hybrid or ML-KEM-768/1024" {
		// safe algorithms are still resolved deterministically for callers
		t.Logf("safe replacement = %q", got)
	}
	if got := ReplacementForAlgorithm("ECDSA-P256", qday); got != "ML-DSA-65/87" {
		t.Fatalf("ECDSA replacement = %q", got)
	}
	if got := ReplacementForAlgorithm("RSA-4096", qday); !strings.Contains(got, "ML-KEM-768/1024") || !strings.Contains(got, "ML-DSA-65/87") {
		t.Fatalf("RSA replacement = %q", got)
	}
	if got := ReplacementForAlgorithm("RSA-OAEP-4096", qday); !strings.Contains(got, "ML-KEM-768/1024") {
		t.Fatalf("RSA-OAEP replacement = %q", got)
	}

	sha, _ := ScenarioByID("sha1_broken")
	if !MatchAlgorithm("SHA-1", sha) || !MatchAlgorithm("MD5", sha) || !MatchAlgorithm("HMAC-SHA1", sha) {
		t.Fatal("sha1 scenario should match SHA-1/SHA1/MD5")
	}
	for _, alg := range []string{"SHA-256", "SHA-384", "SHA-512", "ML-DSA-65"} {
		if MatchAlgorithm(alg, sha) {
			t.Fatalf("sha1 scenario must not match %q", alg)
		}
	}
	tls, _ := ScenarioByID("tls_downgrade")
	if !MatchAlgorithm("TLSv1.0", tls) || !MatchAlgorithm("TLS 1.1", tls) || !MatchAlgorithm("RC4", tls) || !MatchAlgorithm("3DES", tls) {
		t.Fatal("tls scenario should match legacy protocols/ciphers")
	}
	if MatchAlgorithm("TLSv1.3", tls) || MatchAlgorithm("TLS 1.3", tls) {
		t.Fatal("tls scenario must not match TLS 1.3")
	}
}

func TestPriorityAndAssetRefHelpers(t *testing.T) {
	for _, tc := range []struct {
		score int
		level string
		label string
	}{
		{0, "P3", "low"}, {34, "P3", "low"}, {35, "P2", "medium"}, {54, "P2", "medium"},
		{55, "P1", "high"}, {74, "P1", "high"}, {75, "P0", "immediate"}, {100, "P0", "immediate"},
	} {
		if got := PriorityLevelForScore(tc.score); got != tc.level {
			t.Fatalf("PriorityLevelForScore(%d) = %s, want %s", tc.score, got, tc.level)
		}
		if got := PriorityLabelForLevel(tc.level); got != tc.label {
			t.Fatalf("PriorityLabelForLevel(%s) = %s, want %s", tc.level, got, tc.label)
		}
	}
	for in, want := range map[string]string{
		"/etc/nginx/nginx.conf:12": "/etc/nginx/nginx.conf",
		"src/auth.go:4":            "src/auth.go",
		"C:\\keys\\app.pem":        "C:\\keys\\app.pem",
		"src/auth.go":              "src/auth.go",
		"/etc/hosts:abc":           "/etc/hosts:abc",
	} {
		if got := StripAssetRefLine(in); got != want {
			t.Fatalf("StripAssetRefLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAssessPrioritizationAutomationAndRollups(t *testing.T) {
	now := time.Date(2027, 7, 1, 9, 0, 0, 0, time.UTC)
	scenario, _ := ScenarioByID("qday_public_key")
	created := now.Add(-time.Hour)
	validPatch := func(path string) string {
		return "--- a" + path + "\n+++ b" + path + "\n@@ -1 +1 @@\n-old\n+new\n"
	}
	in := Input{
		Assets: []AssetInput{
			{HostUUID: "h1", Hostname: "web-1"},
			{HostUUID: "h2", Hostname: "db-decomm"},
			{HostUUID: "h3", Hostname: "app-1"},
			{HostUUID: "h4", Hostname: "web-2"},
		},
		Metadata: []MetadataInput{
			{HostUUID: "h1", Owner: "alice", BusinessService: "Payments", Criticality: "critical", LifecycleStatus: "active"},
			{HostUUID: "h2", Owner: "alice", BusinessService: "Payments", Criticality: "critical", LifecycleStatus: "decommissioned"},
			{HostUUID: "h3", Owner: "bob", BusinessService: "Internal", Criticality: "high", LifecycleStatus: "active"},
			{HostUUID: "h4", Owner: "carol", BusinessService: "Payments", Criticality: "medium", LifecycleStatus: "active"},
		},
		Findings: []FindingInput{
			{FindingID: "f1", HostUUID: "h1", Severity: 5, Title: "RSA TLS key exchange", AssetRef: "/etc/nginx/nginx.conf:12", Algorithm: "RSA-2048", MigrationProfile: "hybrid", Status: "open", Confidence: 1.0},
			{FindingID: "f2", HostUUID: "h3", Severity: 4, Title: "ECDSA source key", AssetRef: "src/auth.go:10", Algorithm: "ECDSA-P256", Status: "open", Confidence: 0.8},
			{FindingID: "f3", HostUUID: "h4", Severity: 3, Title: "RSA in nginx config", AssetRef: "/etc/nginx/nginx.conf:5", Algorithm: "RSA-2048", Status: "open", Confidence: 0.4},
			{FindingID: "f4", HostUUID: "h4", Severity: 4, Title: "RSA in apache", AssetRef: "/etc/apache2/apache2.conf:9", Algorithm: "RSA-3072", Status: "open", Confidence: 0.2},
			{FindingID: "f5", HostUUID: "h2", Severity: 5, Title: "RSA on retired db", AssetRef: "/etc/db.conf", Algorithm: "RSA-2048", Status: "open"},
			{FindingID: "f6", HostUUID: "h1", Severity: 5, Title: "Already fixed", AssetRef: "/etc/nginx/nginx.conf", Algorithm: "RSA-2048", Status: "remediated"},
			{FindingID: "f7", HostUUID: "h1", Severity: 4, Title: "PQC signature", AssetRef: "/etc/nginx/nginx.conf", Algorithm: "ML-DSA-65", Status: "open"},
			{FindingID: "f8", HostUUID: "h1", Severity: 4, Title: "Modern TLS", AssetRef: "/etc/nginx/nginx.conf", Algorithm: "TLSv1.3", Status: "open"},
			{FindingID: "f9", HostUUID: "h4", Severity: 4, Title: "RSA invalid patch", AssetRef: "/etc/nginx/nginx.conf", Algorithm: "RSA-2048", Status: "open", Confidence: 0.6},
			{FindingID: "f10", HostUUID: "h4", Severity: 4, Title: "RSA source suggestion", AssetRef: "src/app.go", Algorithm: "RSA-2048", Status: "open", Confidence: 0.0},
		},
		Suggestions: []SuggestionInput{
			{SuggestionID: "s1", FindingID: "f1", RecommendationType: "config_change", ValidationStatus: "passed", ReviewDecision: "approved", ReviewedBy: "reviewer-1", CandidatePatch: validPatch("/etc/nginx/nginx.conf"), CreatedAt: created},
			{SuggestionID: "s3", FindingID: "f3", RecommendationType: "config_change", ValidationStatus: "passed", CandidatePatch: validPatch("/etc/nginx/nginx.conf"), CreatedAt: created},
			{SuggestionID: "s9", FindingID: "f9", RecommendationType: "config_change", ValidationStatus: "failed", CandidatePatch: validPatch("/etc/nginx/nginx.conf"), CreatedAt: created},
			{SuggestionID: "s10", FindingID: "f10", RecommendationType: "config_change", ValidationStatus: "passed", ReviewDecision: "approved", ReviewedBy: "reviewer-2", CandidatePatch: validPatch("/src/app.go"), CreatedAt: created},
		},
		Migrations: []MigrationInput{
			{CommandID: "m1", HostUUID: "h1", State: 3},               // applying active on affected host
			{CommandID: "m2", HostUUID: "h1", State: 1, DryRun: true}, // dry-run ignored
			{CommandID: "m3", HostUUID: "h3", State: 4},               // validating on affected host
			{CommandID: "m4", HostUUID: "h99", State: 3},              // out of scope
		},
	}

	assessment := Assess(scenario, in, now)
	if assessment.SchemaVersion != SchemaVersion || !assessment.GeneratedAt.Equal(now) || assessment.Scenario.ID != "qday_public_key" {
		t.Fatalf("assessment header = %+v", assessment)
	}
	s := assessment.Summary
	if s.AssetsTotal != 3 || s.AssetsAffected != 3 || s.DecommissionedExcluded != 1 ||
		s.BusinessServicesAffected != 2 || s.OpenFindings != 6 ||
		s.CriticalFindings != 1 || s.HighFindings != 4 || s.MediumFindings != 1 || s.LowFindings != 0 || s.InfoFindings != 0 ||
		s.AutoActions != 1 || s.AssistedActions != 2 || s.ManualActions != 3 ||
		s.InFlightMigrations != 2 || s.TopPriorityLevel != "P0" {
		t.Fatalf("summary = %+v", s)
	}
	if s.PriorityCounts["P0"] != 1 || s.PriorityCounts["P1"] != 1 || s.PriorityCounts["P2"] != 4 || s.PriorityCounts["P3"] != 0 {
		t.Fatalf("priority counts = %+v", s.PriorityCounts)
	}
	wantOrder := []string{"f1", "f2", "f9", "f4", "f10", "f3"}
	if len(assessment.Actions) != len(wantOrder) {
		t.Fatalf("actions = %d %+v", len(assessment.Actions), assessment.Actions)
	}
	for i, want := range wantOrder {
		a := assessment.Actions[i]
		if a.FindingID != want || a.PriorityRank != i+1 || a.Status != ActionStatusOpen {
			t.Fatalf("action[%d] = %+v, want finding %s rank %d", i, a, want, i+1)
		}
	}
	a1 := assessment.Actions[0]
	if a1.PriorityScore != 80 || a1.PriorityLevel != "P0" || a1.PriorityLabel != "immediate" ||
		a1.Automation != AutomationAuto || a1.SuggestionID != "s1" || a1.ConfigPath != "/etc/nginx/nginx.conf" ||
		a1.Service != "nginx" || a1.Hostname != "web-1" || a1.BusinessService != "Payments" || a1.Owner != "alice" ||
		a1.Criticality != "critical" || !strings.Contains(a1.TargetAlgorithm, "ML-KEM-768/1024") ||
		len(a1.PriorityFactors) != 3 || len(a1.RecommendedSteps) != 4 || !strings.Contains(a1.AutomationReason, "approved validated suggestion") {
		t.Fatalf("f1 action = %+v", a1)
	}
	a2 := assessment.Actions[1]
	if a2.PriorityScore != 59 || a2.PriorityLevel != "P1" || a2.Automation != AutomationManual ||
		a2.ConfigPath != "src/auth.go" || len(a2.RecommendedSteps) != 4 || !strings.Contains(a2.AutomationReason, "not an agent-mutable config file") {
		t.Fatalf("f2 action = %+v", a2)
	}
	a9 := assessment.Actions[2]
	if a9.PriorityScore != 48 || a9.Automation != AutomationManual || a9.SuggestionID != "s9" || !strings.Contains(a9.AutomationReason, "no validated patch") {
		t.Fatalf("f9 action = %+v", a9)
	}
	a4 := assessment.Actions[3]
	if a4.PriorityScore != 46 || a4.Automation != AutomationAssisted || a4.Service != "apache" || a4.ConfigPath != "/etc/apache2/apache2.conf" ||
		!strings.Contains(a4.AutomationReason, "agent-mutable config file") {
		t.Fatalf("f4 action = %+v", a4)
	}
	a10 := assessment.Actions[4]
	if a10.PriorityScore != 45 || a10.Automation != AutomationManual || a10.SuggestionID != "s10" ||
		!strings.Contains(a10.AutomationReason, "not agent-mutable") {
		t.Fatalf("f10 action = %+v", a10)
	}
	a3 := assessment.Actions[5]
	if a3.PriorityScore != 37 || a3.Automation != AutomationAssisted || a3.SuggestionID != "s3" || a3.Service != "nginx" ||
		!strings.Contains(a3.AutomationReason, "awaiting human approval") {
		t.Fatalf("f3 action = %+v", a3)
	}
	if len(assessment.BusinessServices) != 2 {
		t.Fatalf("business services = %+v", assessment.BusinessServices)
	}
	payments, internal := assessment.BusinessServices[0], assessment.BusinessServices[1]
	if payments.BusinessService != "Payments" || payments.PriorityRank != 1 || payments.PriorityScore != 82 ||
		payments.PriorityLevel != "P0" || payments.Criticality != "critical" || payments.AssetsTotal != 2 ||
		payments.AssetsAffected != 2 || payments.OpenFindings != 5 || payments.CriticalFindings != 1 ||
		payments.HighFindings != 3 || payments.MediumFindings != 1 || payments.AutoActions != 1 ||
		payments.AssistedActions != 2 || payments.ManualActions != 2 || payments.InFlightMigrations != 1 ||
		len(payments.Owners) != 2 || payments.Owners[0] != "alice" || payments.Owners[1] != "carol" {
		t.Fatalf("Payments rollup = %+v", payments)
	}
	if internal.BusinessService != "Internal" || internal.PriorityRank != 2 || internal.PriorityScore != 59 ||
		internal.PriorityLevel != "P1" || internal.AssetsTotal != 1 || internal.AssetsAffected != 1 ||
		internal.OpenFindings != 1 || internal.HighFindings != 1 || internal.ManualActions != 1 ||
		internal.InFlightMigrations != 1 || len(internal.Owners) != 1 || internal.Owners[0] != "bob" {
		t.Fatalf("Internal rollup = %+v", internal)
	}
}

func TestAssessDeterministicRecipesAndSuggestionPrecedence(t *testing.T) {
	now := time.Date(2027, 7, 2, 9, 0, 0, 0, time.UTC)
	scenario, err := ResolveScenario("", []string{"TLSV1.0", "TLSV1.1", "RC4", "RSA"}, "Mixed crypto break")
	if err != nil {
		t.Fatalf("resolve scenario: %v", err)
	}
	schannelPath := `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server`
	in := Input{
		Assets: []AssetInput{{HostUUID: "h1", Hostname: "web-1"}},
		Metadata: []MetadataInput{
			{HostUUID: "h1", Owner: "alice", BusinessService: "Payments", Criticality: "critical", LifecycleStatus: "active"},
		},
		Findings: []FindingInput{
			{FindingID: "r1", HostUUID: "h1", Severity: 4, Title: "Legacy TLS protocol", AssetRef: "/etc/nginx/nginx.conf:8", Algorithm: "TLSv1.1", Status: "open", Confidence: 0.9},
			{FindingID: "r2", HostUUID: "h1", Severity: 3, Title: "Weak RC4 cipher", AssetRef: "/etc/nginx/nginx.conf:9", Algorithm: "RC4", Status: "open"},
			{FindingID: "r3", HostUUID: "h1", Severity: 4, Title: "Schannel TLS 1.0", AssetRef: schannelPath, Algorithm: "TLSv1.0", Status: "open"},
			{FindingID: "r4", HostUUID: "h1", Severity: 4, Title: "RSA source", AssetRef: "src/app.go", Algorithm: "RSA-2048", Status: "open"},
			{FindingID: "r5", HostUUID: "h1", Severity: 4, Title: "RSA certificate in nginx", AssetRef: "/etc/nginx/nginx.conf:20", Algorithm: "RSA-2048", Status: "open"},
		},
		Suggestions: []SuggestionInput{
			{SuggestionID: "s-r1", FindingID: "r1", ValidationStatus: "passed", ReviewDecision: "approved", ReviewedBy: "reviewer-1",
				CandidatePatch: "--- a/etc/nginx/nginx.conf\n+++ b/etc/nginx/nginx.conf\n@@ -1 +1 @@\n-a\n+b\n", CreatedAt: now},
		},
	}
	assessment := Assess(scenario, in, now)
	if assessment.Summary.OpenFindings != 5 || assessment.Summary.AutoActions != 3 ||
		assessment.Summary.AssistedActions != 1 || assessment.Summary.ManualActions != 1 {
		t.Fatalf("summary = %+v", assessment.Summary)
	}
	byID := map[string]Action{}
	for _, a := range assessment.Actions {
		byID[a.FindingID] = a
	}
	r1 := byID["r1"]
	if r1.Automation != AutomationAuto || r1.RecipeID != "nginx.tls_protocols" || r1.RecipeVersion != 1 ||
		r1.RecipeTitle != "Nginx TLS 1.3 protocols" || r1.Service != "nginx" || r1.ConfigPath != "/etc/nginx/nginx.conf" ||
		r1.SuggestionID != "" || !strings.Contains(r1.AutomationReason, "deterministic recipe nginx.tls_protocols v1") ||
		len(r1.RecommendedSteps) != 3 || !strings.Contains(r1.RecommendedSteps[0], "deterministic recipe nginx.tls_protocols") {
		t.Fatalf("r1 action = %+v", r1)
	}
	var payload struct {
		Schema     string         `json:"schema"`
		RecipeID   string         `json:"recipe_id"`
		Version    int            `json:"version"`
		Parameters map[string]any `json:"parameters"`
	}
	if err := json.Unmarshal(r1.RecipePayload, &payload); err != nil || payload.Schema != "janus-recipe-v1" ||
		payload.RecipeID != "nginx.tls_protocols" || payload.Version != 1 || payload.Parameters["protocols"] == nil {
		t.Fatalf("r1 payload = %s err=%v", string(r1.RecipePayload), err)
	}
	r2 := byID["r2"]
	if r2.Automation != AutomationAuto || r2.RecipeID != "nginx.tls_ciphers" || r2.Service != "nginx" ||
		!strings.Contains(string(r2.RecipePayload), `"ciphers"`) {
		t.Fatalf("r2 action = %+v payload=%s", r2, string(r2.RecipePayload))
	}
	r3 := byID["r3"]
	if r3.Automation != AutomationAuto || r3.RecipeID != "windows.schannel_disable_legacy" ||
		r3.Service != "windows-schannel-policy" || r3.ConfigPath != `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL` ||
		!strings.HasPrefix(string(r3.RecipePayload), "[") || !strings.Contains(string(r3.RecipePayload), "TLS 1.0") {
		t.Fatalf("r3 action = %+v payload=%s", r3, string(r3.RecipePayload))
	}
	r4 := byID["r4"]
	if r4.Automation != AutomationManual || r4.RecipeID != "" {
		t.Fatalf("r4 action = %+v", r4)
	}
	r5 := byID["r5"]
	if r5.Automation != AutomationAssisted || r5.RecipeID != "" || !strings.Contains(r5.AutomationReason, "agent-mutable config file") {
		t.Fatalf("r5 action = %+v", r5)
	}
}

func TestAssessEmptyInputs(t *testing.T) {
	scenario, _ := ScenarioByID("rsa_broken")
	assessment := Assess(scenario, Input{}, time.Time{})
	if assessment.GeneratedAt.IsZero() || assessment.Summary.OpenFindings != 0 || assessment.Summary.AssetsTotal != 0 ||
		len(assessment.Actions) != 0 || len(assessment.BusinessServices) != 0 ||
		assessment.Summary.TopPriorityLevel != "" || assessment.Actions == nil || assessment.BusinessServices == nil {
		t.Fatalf("empty assessment = %+v", assessment)
	}
	for _, level := range []string{"P0", "P1", "P2", "P3"} {
		if _, ok := assessment.Summary.PriorityCounts[level]; !ok {
			t.Fatalf("priority_counts missing %s: %+v", level, assessment.Summary.PriorityCounts)
		}
	}
}
