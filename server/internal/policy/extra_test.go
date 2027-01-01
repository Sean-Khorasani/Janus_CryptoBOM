package policy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
)

func findingRules(payload *pb.CbomTelemetryPayload) map[string]*pb.CryptoFinding {
	out := map[string]*pb.CryptoFinding{}
	for _, f := range payload.Findings {
		out[f.PolicyRuleId] = f
	}
	return out
}

func TestAssessForDryRunOfflineAndCNSARules(t *testing.T) {
	e := NewEngine(NIST2026Profile())
	payload := &pb.CbomTelemetryPayload{
		Components: []*pb.CbomComponent{{
			BomRef: "file:crypto.go",
			Name:   "crypto.go",
			Algorithms: []*pb.CryptoAlgorithm{
				{Name: "ECDSA", Family: "ECC", Role: pb.CryptoRoleSignature, Curve: "P-256", Confidence: 0.9},
				{Name: "SHA-256", Role: pb.CryptoRoleHash, Confidence: 0.9},
				{Name: "AES-128", Role: pb.CryptoRoleSymmetric, Confidence: 0.9},
				{Name: "AES-256", Role: pb.CryptoRoleSymmetric, Confidence: 0.9},
			},
		}},
	}
	cnsa := Profile{
		Version: "cnsa-2.0", MinimumRSAKeyBits: 3072, MinimumDHSafePrimeBits: 3072,
		RequireTLS13: true, RequireHybridPQTLS13: true, MinimumConfidence: 0.4,
	}
	e.AssessForDryRun(payload, cnsa)
	rules := findingRules(payload)
	for _, rule := range []string{"JANUS-PQC-001", "JANUS-CNSA-001", "JANUS-CNSA-002", "JANUS-CNSA-003"} {
		if rules[rule] == nil {
			t.Fatalf("missing %s in findings: %+v", rule, payload.Findings)
		}
	}
	if rules["JANUS-CNSA-001"].Severity != pb.RiskSeverityHigh || rules["JANUS-CNSA-002"].Severity != pb.RiskSeverityMedium ||
		rules["JANUS-CNSA-003"].Severity != pb.RiskSeverityHigh {
		t.Fatalf("CNSA severities wrong: %+v", rules)
	}
	// Calling again under a non-CNSA profile must not duplicate existing findings.
	before := len(payload.Findings)
	e.AssessForDryRun(payload, NIST2026Profile())
	if len(payload.Findings) != before {
		t.Fatalf("re-assessment added duplicate findings: before=%d after=%d", before, len(payload.Findings))
	}
	if e.osv == nil {
		t.Fatal("AssessForDryRun mutated engine OSV client state")
	}
}

func TestAssessNetworkRules(t *testing.T) {
	e := NewEngine(NIST2026Profile())
	payload := &pb.CbomTelemetryPayload{
		NetworkObservations: []*pb.NetworkObservation{
			{Endpoint: "tcp://plain.example:80", Protocol: "http", Cleartext: true},
			{
				Endpoint: "tls://legacy.example:443", Protocol: "https", TlsVersion: "TLSv1.2",
				CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", NamedGroup: "secp256r1",
				SignatureAlgorithm: "sha256WithRSAEncryption",
			},
			{
				Endpoint: "tls://modern.example:443", Protocol: "https", TlsVersion: "TLSv1.3",
				CipherSuite: "TLS_AES_256_GCM_SHA384", NamedGroup: "X25519MLKEM768",
				SignatureAlgorithm: "ML-DSA-65", PqcHybrid: true,
			},
		},
	}
	e.AssessForDryRun(payload, NIST2026Profile())
	rules := findingRules(payload)
	for _, rule := range []string{"JANUS-NET-001", "JANUS-NET-002", "JANUS-PQC-005", "JANUS-PQC-006"} {
		if rules[rule] == nil {
			t.Fatalf("missing network rule %s: %+v", rule, payload.Findings)
		}
	}
	// The compliant TLS 1.3 hybrid endpoint must not add findings.
	for _, f := range payload.Findings {
		if f.AssetRef == "tls://modern.example:443" {
			t.Fatalf("unexpected finding for modern endpoint: %+v", f)
		}
	}
	// Without RequireHybridPQTLS13, the classical key-exchange note is omitted.
	payload2 := &pb.CbomTelemetryPayload{NetworkObservations: []*pb.NetworkObservation{{
		Endpoint: "tls://legacy2.example:443", Protocol: "https", TlsVersion: "TLSv1.3",
		NamedGroup: "X25519", SignatureAlgorithm: "ML-DSA-65",
	}}}
	p := NIST2026Profile()
	p.RequireHybridPQTLS13 = false
	e.AssessForDryRun(payload2, p)
	if findingRules(payload2)["JANUS-PQC-005"] != nil {
		t.Fatalf("hybrid requirement disabled but PQC-005 reported: %+v", payload2.Findings)
	}
}

func TestLocalAdvisoryAndVersionHelpers(t *testing.T) {
	e := NewEngine(NIST2026Profile())
	payload := &pb.CbomTelemetryPayload{
		Components: []*pb.CbomComponent{{
			BomRef: "pkg:golang.org/x/crypto@0.16.0", Name: "golang.org/x/crypto", Version: "0.16.0", Language: "Go",
		}},
	}
	e.AssessForDryRun(payload, NIST2026Profile())
	if findingRules(payload)["CVE-2023-48795"] == nil {
		t.Fatalf("expected local advisory CVE-2023-48795, got %+v", payload.Findings)
	}
	if compareVersions("0.16.0", "0.17.0") != -1 || compareVersions("0.17.0", "0.16.0") != 1 || compareVersions("0.17.0", "0.17.0") != 0 {
		t.Fatal("compareVersions ordering wrong")
	}
	if got := parseVersion("v1.2.3"); got != [3]int{1, 2, 3} {
		t.Fatalf("parseVersion(v1.2.3) = %v", got)
	}
	if got := parseVersion("2"); got != [3]int{2, 0, 0} {
		t.Fatalf("parseVersion(2) = %v", got)
	}
}

func TestOSVClientOfflineMockAndHelpers(t *testing.T) {
	// Disabled client returns no results without network access.
	disabled := NewOSVClient(false)
	if vulns, err := disabled.QueryPackage("Go", "openssl", "1.0.0"); err != nil || len(vulns) != 0 {
		t.Fatalf("disabled query = %+v err=%v", vulns, err)
	}

	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/query" || r.Method != http.MethodPost {
			t.Errorf("unexpected OSV request %s %s", r.Method, r.URL.Path)
		}
		var query osvQueryRequest
		if err := json.NewDecoder(r.Body).Decode(&query); err != nil {
			t.Errorf("decode OSV query: %v", err)
		}
		if query.Package == nil || query.Package.Ecosystem != "Go" || query.Version != "1.2.3" {
			t.Errorf("OSV query = %+v", query)
		}
		_, _ = w.Write([]byte(`{"vulns":[{"id":"OSV-1","summary":"crypto handshake issue","details":"TLS details","severity":[{"type":"CVSS_V3","score":"9.1"}],"affected":[{"package":{"name":"openssl","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.4"}]}]}]}]}`))
	}))
	defer srv.Close()
	client := NewOSVClient(true)
	client.baseURL = srv.URL
	client.client = srv.Client()

	vulns, err := client.QueryPackage("Go", "openssl", "1.2.3")
	if err != nil || len(vulns) != 1 || vulns[0].ID != "OSV-1" {
		t.Fatalf("query result = %+v err=%v", vulns, err)
	}
	// Second call is served from cache (no new HTTP request).
	if _, err := client.QueryPackage("Go", "openssl", "1.2.3"); err != nil {
		t.Fatalf("cached query: %v", err)
	}
	if requests != 1 {
		t.Fatalf("OSV requests = %d, want 1 (cache hit expected)", requests)
	}
	// Unsupported ecosystem short-circuits without network.
	if vulns, err := client.QueryPackage("unknown-ecosystem", "x", "1"); err != nil || len(vulns) != 0 {
		t.Fatalf("unknown ecosystem query = %+v err=%v", vulns, err)
	}

	relevant := FilterCryptoRelevant([]OSVVulnerability{
		{ID: "A", Summary: "crypto handshake issue"},
		{ID: "B", Summary: "layout glitch", Details: "unrelated"},
	})
	if len(relevant) != 1 || relevant[0].ID != "A" {
		t.Fatalf("FilterCryptoRelevant = %+v", relevant)
	}
	for in, want := range map[string]string{
		"go": "Go", "golang": "Go", "npm": "npm", "node": "npm", "pypi": "PyPI", "python": "PyPI",
		"maven": "Maven", "jvm": "Maven", "nuget": "NuGet", "crates.io": "crates.io", "rubygems": "RubyGems",
		"packagist": "Packagist", "other": "",
	} {
		if got := mapEcosystem(in); got != want {
			t.Fatalf("mapEcosystem(%q) = %q, want %q", in, got, want)
		}
	}
	for _, tc := range []struct {
		sev  []OSVSeverity
		want int32
	}{
		{[]OSVSeverity{{Type: "CVSS_V3", Score: "9.5"}}, 5},
		{[]OSVSeverity{{Type: "CVSS_V3", Score: "7.5"}}, 4},
		{[]OSVSeverity{{Type: "CVSS_V3", Score: "5.0"}}, 3},
		{[]OSVSeverity{{Type: "CVSS_V3", Score: "2.0"}}, 2},
		{[]OSVSeverity{{Type: "CVSS_V4", Score: "9.0"}}, 5},
		{[]OSVSeverity{{Type: "CVSS_V3", Score: "not-a-score"}}, 3},
		{nil, 3},
	} {
		if got := OSVSeverityToJanus(tc.sev); got != tc.want {
			t.Fatalf("OSVSeverityToJanus(%+v) = %d, want %d", tc.sev, got, tc.want)
		}
	}
	for score, want := range map[float64]int32{9.0: 5, 8.9: 4, 7.0: 4, 6.9: 3, 4.0: 3, 3.9: 2} {
		if got := cvssScoreToJanus(score); got != want {
			t.Fatalf("cvssScoreToJanus(%v) = %d, want %d", score, got, want)
		}
	}
	if fixed := GetFixedVersion(vulns[0]); fixed != "1.2.4" {
		t.Fatalf("GetFixedVersion = %q", fixed)
	}
	if fixed := GetFixedVersion(OSVVulnerability{ID: "none"}); fixed != "unknown" {
		t.Fatalf("GetFixedVersion(unknown) = %q", fixed)
	}

	// Malformed/500/network failures are non-fatal and return empty results.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	client2 := NewOSVClient(true)
	client2.baseURL = failSrv.URL
	client2.client = failSrv.Client()
	if vulns, err := client2.QueryPackage("Go", "pkg", "1.0.0"); err != nil || len(vulns) != 0 {
		t.Fatalf("500 OSV response = %+v err=%v", vulns, err)
	}
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not-json"))
	}))
	defer badSrv.Close()
	client3 := NewOSVClient(true)
	client3.baseURL = badSrv.URL
	client3.client = badSrv.Client()
	if vulns, err := client3.QueryPackage("Go", "pkg", "1.0.0"); err != nil || len(vulns) != 0 {
		t.Fatalf("malformed OSV response = %+v err=%v", vulns, err)
	}
	client4 := NewOSVClient(true)
	client4.baseURL = "http://127.0.0.1:1"
	if vulns, err := client4.QueryPackage("Go", "pkg", "1.0.0"); err != nil || len(vulns) != 0 {
		t.Fatalf("network-error OSV response = %+v err=%v", vulns, err)
	}
	// OSV findings returned by assessment are filtered and formatted.
	payload := &pb.CbomTelemetryPayload{Components: []*pb.CbomComponent{{
		BomRef: "pkg:openssl@1.2.3", Name: "openssl", Version: "1.2.3", Language: "Go",
	}}}
	engine := NewEngine(NIST2026Profile())
	engine.osv = client
	engine.AssessWithProfile(payload, NIST2026Profile())
	if findingRules(payload)["OSV-1"] == nil {
		t.Fatalf("expected OSV finding OSV-1, got %+v", payload.Findings)
	}
	if !strings.Contains(findingRules(payload)["OSV-1"].Description, "1.2.4") {
		t.Fatalf("OSV finding description missing fixed version: %+v", findingRules(payload)["OSV-1"])
	}
}
