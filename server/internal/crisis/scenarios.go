// Package crisis holds the self-contained crypto-crisis response domain:
// scenario catalog, business-service exposure assessment, prioritized
// auto/manual action plan generation and risk scoring. It has no database or
// HTTP dependencies so it can be reused by API handlers, workers and tests.
package crisis

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SchemaVersion identifies the machine-readable crisis assessment/plan JSON contract.
const SchemaVersion = "janus-crisis-plan-v1"

// Plan statuses.
const (
	PlanStatusActive     = "active"
	PlanStatusMitigating = "mitigating"
	PlanStatusResolved   = "resolved"
)

// Action statuses.
const (
	ActionStatusOpen       = "open"
	ActionStatusInProgress = "in_progress"
	ActionStatusBlocked    = "blocked"
	ActionStatusDone       = "done"
	ActionStatusDismissed  = "dismissed"
)

// Automation modes.
const (
	AutomationAuto     = "auto"
	AutomationAssisted = "assisted"
	AutomationManual   = "manual"
)

var (
	// ErrUnknownScenario is returned when a requested built-in scenario ID does not exist.
	ErrUnknownScenario = errors.New("crisis scenario not found")
	// ErrInvalidScenario is returned for malformed custom scenario input.
	ErrInvalidScenario = errors.New("invalid crisis scenario")
)

// Scenario describes a declared cryptographic crisis (what is broken, what to
// migrate to, and immediate containment guidance).
type Scenario struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Severity           string            `json:"severity"`
	Urgency            string            `json:"urgency"`
	Summary            string            `json:"summary"`
	AffectedAlgorithms []string          `json:"affected_algorithms"`
	SafeAlgorithms     []string          `json:"safe_algorithms,omitempty"`
	ReplacementTargets map[string]string `json:"replacement_targets"`
	DefaultReplacement string            `json:"default_replacement"`
	RecommendedProfile string            `json:"recommended_profile,omitempty"`
	ContainmentSteps   []string          `json:"containment_steps"`
}

var safeAlgorithms = []string{"ML-KEM", "ML-DSA", "SLH-DSA", "X25519MLKEM", "MLKEM"}

var builtinScenarios = []Scenario{
	{
		ID:       "qday_public_key",
		Name:     "Q-Day public-key break",
		Severity: "critical",
		Urgency:  "immediate",
		Summary: "Classical public-key cryptography (RSA, ECC, DH, DSA) is assumed broken or untrustworthy; " +
			"all key establishment and signatures must move to PQC or hybrid algorithms.",
		AffectedAlgorithms: []string{"RSA", "ECDSA", "ECDH", "EDDSA", "X25519", "X448", "DSA", "DIFFIE-HELLMAN"},
		SafeAlgorithms:     safeAlgorithms,
		ReplacementTargets: map[string]string{
			"RSA":            "ML-KEM-768/1024 (key establishment) and ML-DSA-65/87 (signatures)",
			"ECDSA":          "ML-DSA-65/87",
			"EDDSA":          "ML-DSA-65/87",
			"ECDH":           "ML-KEM-768/1024 or hybrid X25519MLKEM768",
			"X25519":         "X25519MLKEM768 hybrid or ML-KEM-768/1024",
			"X448":           "ML-KEM-1024",
			"DSA":            "ML-DSA-65/87",
			"DIFFIE-HELLMAN": "ML-KEM-768/1024",
		},
		DefaultReplacement: "Hybrid X25519MLKEM768 + ML-DSA-65/87 (see active policy profile)",
		RecommendedProfile: "hybrid-tls13-mlkem-mldsa",
		ContainmentSteps: []string{
			"Freeze issuance or renewal of classical-only certificates and code-signing artifacts",
			"Disable classical-only key exchange and signature algorithms at TLS terminators, load balancers and VPN gateways",
			"Rotate long-lived keys, certificates and secrets protected only by classical public-key cryptography",
			"Prioritize long-retention confidential data flows for hybrid PQC key establishment",
		},
	},
	{
		ID:       "rsa_broken",
		Name:     "RSA cryptanalysis break",
		Severity: "critical",
		Urgency:  "immediate",
		Summary: "RSA keys, signatures and key transport are assumed compromised; migrate RSA uses to " +
			"ML-KEM/ML-DSA and rotate RSA key material.",
		AffectedAlgorithms: []string{"RSA", "PKCS#1", "PKCS1"},
		SafeAlgorithms:     safeAlgorithms,
		ReplacementTargets: map[string]string{
			"RSA":    "ML-KEM-768/1024 for key establishment and ML-DSA-65/87 for signatures",
			"PKCS#1": "ML-KEM-768/1024 or ML-DSA-65/87",
			"PKCS1":  "ML-KEM-768/1024 or ML-DSA-65/87",
		},
		DefaultReplacement: "ML-KEM-768/1024 + ML-DSA-65/87",
		RecommendedProfile: "hybrid-tls13-mlkem-mldsa",
		ContainmentSteps: []string{
			"Stop using RSA keys for new TLS sessions, signatures and token wrapping",
			"Revoke and rotate RSA certificates, SSH keys, JWKS/key-wrap keys and code-signing keys",
			"Move TLS to hybrid X25519MLKEM768 and signatures to ML-DSA-65/87",
		},
	},
	{
		ID:       "sha1_broken",
		Name:     "SHA-1 / MD5 collision break",
		Severity: "critical",
		Urgency:  "immediate",
		Summary: "SHA-1 and MD5 digests/signatures are no longer collision resistant; replace them with " +
			"SHA-256/384 and PQC signatures.",
		AffectedAlgorithms: []string{"SHA-1", "SHA1", "MD5"},
		SafeAlgorithms:     append(append([]string{}, safeAlgorithms...), "SHA-256", "SHA-384", "SHA-512", "SHA3"),
		ReplacementTargets: map[string]string{
			"SHA-1": "SHA-256/384 digests or ML-DSA-65/87 signatures",
			"SHA1":  "SHA-256/384 digests or ML-DSA-65/87 signatures",
			"MD5":   "SHA-256/384 digests or ML-DSA-65/87 signatures",
		},
		DefaultReplacement: "SHA-256/384 digests and ML-DSA-65/87 signatures",
		RecommendedProfile: "hybrid-tls13-mlkem-mldsa",
		ContainmentSteps: []string{
			"Disable SHA-1/MD5 signatures, certificates, JWT/OCSP checks and integrity fingerprints",
			"Re-issue certificates and signed artifacts with SHA-256+ and PQC signatures where supported",
			"Invalidate cached signatures and checksums that rely on SHA-1 or MD5",
		},
	},
	{
		ID:                 "tls_downgrade",
		Name:               "TLS downgrade / weak protocol break",
		Severity:           "high",
		Urgency:            "immediate",
		Summary:            "TLS 1.0/1.1, SSLv3 or legacy ciphers are untrustworthy; force TLS 1.3 with PQC/hybrid key exchange.",
		AffectedAlgorithms: []string{"TLSV1.0", "TLSV1.1", "TLS 1.0", "TLS 1.1", "SSLV3", "SSL 3", "RC4", "3DES"},
		SafeAlgorithms:     append(append([]string{}, safeAlgorithms...), "TLSV1.3", "TLS 1.3"),
		ReplacementTargets: map[string]string{
			"TLSV1.0": "TLS 1.3 with X25519MLKEM768 hybrid key exchange",
			"TLSV1.1": "TLS 1.3 with X25519MLKEM768 hybrid key exchange",
			"TLS 1.0": "TLS 1.3 with X25519MLKEM768 hybrid key exchange",
			"TLS 1.1": "TLS 1.3 with X25519MLKEM768 hybrid key exchange",
			"SSLV3":   "TLS 1.3 with X25519MLKEM768 and ML-DSA-65/87",
			"SSL 3":   "TLS 1.3 with X25519MLKEM768 and ML-DSA-65/87",
			"RC4":     "TLS 1.3 AEAD (AES-GCM or ChaCha20-Poly1305)",
			"3DES":    "TLS 1.3 AEAD (AES-GCM or ChaCha20-Poly1305)",
		},
		DefaultReplacement: "TLS 1.3 with hybrid X25519MLKEM768 and ML-DSA-65/87",
		RecommendedProfile: "hybrid-tls13-mlkem-mldsa",
		ContainmentSteps: []string{
			"Disable TLS 1.0/1.1, SSLv3 and legacy ciphers on ingress and egress endpoints",
			"Enforce TLS 1.3 with AEAD suites and hybrid PQC key exchange",
			"Re-scan endpoints and verify the negotiated protocol and cipher suites",
		},
	},
}

func cloneScenario(s Scenario) Scenario {
	out := s
	out.AffectedAlgorithms = append([]string{}, s.AffectedAlgorithms...)
	out.SafeAlgorithms = append([]string{}, s.SafeAlgorithms...)
	out.ReplacementTargets = make(map[string]string, len(s.ReplacementTargets))
	for k, v := range s.ReplacementTargets {
		out.ReplacementTargets[k] = v
	}
	out.ContainmentSteps = append([]string{}, s.ContainmentSteps...)
	return out
}

// Scenarios returns the built-in crisis scenario catalog in stable order.
func Scenarios() []Scenario {
	out := make([]Scenario, len(builtinScenarios))
	for i, s := range builtinScenarios {
		out[i] = cloneScenario(s)
	}
	return out
}

// ScenarioByID looks up a built-in scenario by ID (case-insensitive).
func ScenarioByID(id string) (Scenario, bool) {
	want := strings.TrimSpace(id)
	for _, s := range builtinScenarios {
		if strings.EqualFold(s.ID, want) {
			return cloneScenario(s), true
		}
	}
	return Scenario{}, false
}

func validScenarioText(value string, maxRunes int, allowEmpty bool) bool {
	if !utf8.ValidString(value) {
		return false
	}
	if !allowEmpty && strings.TrimSpace(value) == "" {
		return false
	}
	if utf8.RuneCountInString(value) > maxRunes {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ResolveScenario returns the built-in scenario for scenarioID, or builds a
// validated custom scenario from affectedAlgorithms when no built-in ID is
// supplied.
func ResolveScenario(scenarioID string, affectedAlgorithms []string, title string) (Scenario, error) {
	if id := strings.TrimSpace(scenarioID); id != "" {
		s, ok := ScenarioByID(id)
		if !ok {
			return Scenario{}, fmt.Errorf("%w: %s", ErrUnknownScenario, id)
		}
		return s, nil
	}
	seen := map[string]bool{}
	patterns := make([]string, 0, len(affectedAlgorithms))
	for _, raw := range affectedAlgorithms {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if !validScenarioText(p, 64, false) {
			return Scenario{}, fmt.Errorf("%w: affected_algorithms entries must be 1-64 characters without control characters", ErrInvalidScenario)
		}
		key := strings.ToUpper(p)
		if seen[key] {
			continue
		}
		seen[key] = true
		patterns = append(patterns, p)
	}
	if len(patterns) == 0 {
		return Scenario{}, fmt.Errorf("%w: provide scenario_id or at least one affected_algorithms entry", ErrInvalidScenario)
	}
	if len(patterns) > 20 {
		return Scenario{}, fmt.Errorf("%w: affected_algorithms must contain at most 20 entries", ErrInvalidScenario)
	}
	sort.Strings(patterns)
	name := strings.TrimSpace(title)
	if name == "" {
		name = "Custom crypto crisis"
	}
	if !validScenarioText(name, 160, false) {
		return Scenario{}, fmt.Errorf("%w: title must be 1-160 characters without control characters", ErrInvalidScenario)
	}
	targets := make(map[string]string, len(patterns))
	defaultReplacement := "Approved PQC or stronger replacement per tenant policy"
	for _, p := range patterns {
		targets[p] = defaultReplacement
	}
	return Scenario{
		ID:                 "custom",
		Name:               name,
		Severity:           "critical",
		Urgency:            "immediate",
		Summary:            "Custom crypto crisis scenario affecting: " + strings.Join(patterns, ", "),
		AffectedAlgorithms: patterns,
		SafeAlgorithms:     append([]string{}, safeAlgorithms...),
		ReplacementTargets: targets,
		DefaultReplacement: defaultReplacement,
		RecommendedProfile: "hybrid-tls13-mlkem-mldsa",
		ContainmentSteps: []string{
			"Identify and contain exposure of the affected algorithms",
			"Rotate keys, certificates and secrets that rely on the affected algorithms",
			"Apply approved PQC or stronger replacements and verify with a re-scan",
		},
	}, nil
}

// MatchAlgorithm reports whether a finding algorithm string falls under the
// scenario's affected patterns. Safe (PQC) patterns always win.
func MatchAlgorithm(algorithm string, scenario Scenario) bool {
	alg := strings.ToUpper(strings.TrimSpace(algorithm))
	if alg == "" {
		return false
	}
	for _, safe := range scenario.SafeAlgorithms {
		s := strings.ToUpper(strings.TrimSpace(safe))
		if s != "" && strings.Contains(alg, s) {
			return false
		}
	}
	for _, pattern := range scenario.AffectedAlgorithms {
		p := strings.ToUpper(strings.TrimSpace(pattern))
		if p != "" && strings.Contains(alg, p) {
			return true
		}
	}
	return false
}

// ReplacementForAlgorithm picks the scenario replacement target for a matched
// algorithm string deterministically (longest matching pattern wins).
func ReplacementForAlgorithm(algorithm string, scenario Scenario) string {
	alg := strings.ToUpper(strings.TrimSpace(algorithm))
	keys := make([]string, 0, len(scenario.ReplacementTargets))
	for key := range scenario.ReplacementTargets {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	for _, key := range keys {
		k := strings.ToUpper(strings.TrimSpace(key))
		if k != "" && strings.Contains(alg, k) {
			return scenario.ReplacementTargets[key]
		}
	}
	return scenario.DefaultReplacement
}
