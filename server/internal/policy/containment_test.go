package policy

import (
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
)

func containmentFindings(payload *pb.CbomTelemetryPayload) []*pb.CryptoFinding {
	out := []*pb.CryptoFinding{}
	for _, f := range payload.Findings {
		if strings.HasPrefix(f.PolicyRuleId, "JANUS-CONTAIN-") {
			out = append(out, f)
		}
	}
	return out
}

func TestContainmentDeniedAlgorithmsPolicy(t *testing.T) {
	payload := &pb.CbomTelemetryPayload{
		TelemetryId: "contain-1", HostUuid: "h1",
		Components: []*pb.CbomComponent{
			{BomRef: "nginx", Algorithms: []*pb.CryptoAlgorithm{{Name: "RSA-2048"}, {Name: "TLSv1.2"}}},
			{BomRef: "pqc-app", Algorithms: []*pb.CryptoAlgorithm{{Name: "ML-DSA-65"}, {Name: "ML-KEM-768"}}},
			{BomRef: "legacy-dsa", Algorithms: []*pb.CryptoAlgorithm{{Name: "DSA-1024"}}},
		},
		NetworkObservations: []*pb.NetworkObservation{
			{Endpoint: "legacy.example:443", TlsVersion: "TLSv1.0", CipherSuite: "AES128-SHA", NamedGroup: "X25519MLKEM768"},
			{Endpoint: "pqc.example:443", TlsVersion: "TLSv1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", NamedGroup: "X25519MLKEM768"},
		},
	}
	profile := NIST2026Profile()
	profile.Version = "crisis-contain-v1"
	profile.DeniedAlgorithms = []string{"RSA", "DSA", "TLSv1.0"}
	offline := &Engine{osv: nil}
	offline.assessWithProfile(payload, profile)

	findings := containmentFindings(payload)
	byRule := map[string][]*pb.CryptoFinding{}
	for _, f := range findings {
		byRule[f.PolicyRuleId] = append(byRule[f.PolicyRuleId], f)
	}
	component := byRule["JANUS-CONTAIN-001"]
	if len(component) != 2 {
		t.Fatalf("JANUS-CONTAIN-001 findings = %d (%+v), want RSA-2048 and DSA-1024", len(component), component)
	}
	seen := map[string]bool{}
	for _, f := range component {
		seen[f.Algorithm] = true
		if f.Severity != pb.RiskSeverityCritical || f.MigrationProfile != "crisis-containment" ||
			!strings.Contains(f.Description, "crisis-contain-v1") {
			t.Fatalf("containment component finding = %+v", f)
		}
	}
	if !seen["RSA-2048"] || !seen["DSA-1024"] {
		t.Fatalf("containment component algorithms = %+v, want RSA-2048 and DSA-1024", seen)
	}
	// Safe PQC names containing "DSA" (ML-DSA) and "RSA" are never flagged, and
	// TLSv1.3/hybrid network observation is untouched.
	for _, f := range component {
		if strings.Contains(f.Algorithm, "ML-DSA") || strings.Contains(f.Algorithm, "ML-KEM") {
			t.Fatalf("safe PQC algorithm flagged: %+v", f)
		}
	}
	network := byRule["JANUS-CONTAIN-002"]
	if len(network) != 1 || network[0].AssetRef != "legacy.example:443" || network[0].Algorithm != "TLSv1.0" ||
		network[0].Severity != pb.RiskSeverityCritical || network[0].MigrationProfile != "crisis-containment" {
		t.Fatalf("JANUS-CONTAIN-002 findings = %+v", network)
	}
	// No containment findings when the deny list is empty (normal assessment).
	plain := &pb.CbomTelemetryPayload{
		TelemetryId: "plain-1", HostUuid: "h1",
		Components:          []*pb.CbomComponent{{BomRef: "nginx", Algorithms: []*pb.CryptoAlgorithm{{Name: "RSA-2048"}}}},
		NetworkObservations: []*pb.NetworkObservation{{Endpoint: "legacy.example:443", TlsVersion: "TLSv1.0"}},
	}
	offline.assessWithProfile(plain, NIST2026Profile())
	if got := containmentFindings(plain); len(got) != 0 {
		t.Fatalf("containment findings without deny list = %+v", got)
	}
}
