package httpapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

// ComplianceControl describes an auditable control mapped to Janus policy rule
// prefixes and the evidence expected for it.
type ComplianceControl struct {
	ControlID    string   `json:"control_id"`
	Title        string   `json:"title"`
	RulePrefixes []string `json:"rule_prefixes"`
	Evidence     []string `json:"evidence_required"`
}

// ComplianceFramework is a framework mapping pack exposed for auditors.
type ComplianceFramework struct {
	FrameworkID string              `json:"framework_id"`
	Name        string              `json:"name"`
	Version     string              `json:"version"`
	Description string              `json:"description"`
	Controls    []ComplianceControl `json:"controls"`
}

// ComplianceControlResult is the live tenant-specific assessment of a control.
type ComplianceControlResult struct {
	ComplianceControl
	Status             string   `json:"status"` // pass | fail | gap
	OpenFindings       int      `json:"open_findings"`
	SuppressedByWaiver int      `json:"suppressed_by_exception"`
	EvidenceGaps       []string `json:"evidence_gaps,omitempty"`
}

// ComplianceFrameworkResult couples a framework pack with live control status.
type ComplianceFrameworkResult struct {
	ComplianceFramework
	Controls []ComplianceControlResult `json:"controls"`
}

func complianceFrameworkPacks() []ComplianceFramework {
	return []ComplianceFramework{
		{
			FrameworkID: "nist-pqc-transition",
			Name:        "NIST Post-Quantum Cryptography Transition (FIPS 203/204/205)",
			Version:     "2026.1",
			Description: "Inventory and transition controls aligned to NIST PQC standards.",
			Controls: []ComplianceControl{
				{ControlID: "PQC-INV-1", Title: "Maintain a cryptographic bill of materials", RulePrefixes: []string{"JANUS-PQC", "JANUS-CLASSICAL"}, Evidence: []string{"latest CBOM per managed host", "policy ruleset version", "scan timestamps"}},
				{ControlID: "PQC-KEX-1", Title: "Transition key establishment toward ML-KEM", RulePrefixes: []string{"JANUS-PQC-001", "JANUS-PQC-002", "JANUS-NET-001", "JANUS-NET-002"}, Evidence: []string{"TLS endpoint observations", "key-exchange findings", "migration wave plan"}},
				{ControlID: "PQC-SIG-1", Title: "Transition digital signatures toward ML-DSA/SLH-DSA", RulePrefixes: []string{"JANUS-PQC-004", "JANUS-PQC-005", "JANUS-PQC-006", "JANUS-PQC-007"}, Evidence: []string{"code/binary signature findings", "approved exceptions", "completed migrations"}},
			},
		},
		{
			FrameworkID: "cnsa-2.0",
			Name:        "NSA CNSA 2.0",
			Version:     "2026.1",
			Description: "Commercial National Security Algorithm Suite 2.0 readiness signals.",
			Controls: []ComplianceControl{
				{ControlID: "CNSA-ALG-1", Title: "Eliminate classical/legacy algorithms in national-security scope", RulePrefixes: []string{"JANUS-CNSA-001", "JANUS-CNSA-002", "JANUS-CNSA-003"}, Evidence: []string{"CNSA rule findings", "risk-acceptance exceptions", "remediation records"}},
				{ControlID: "CNSA-TLS-1", Title: "Enforce approved transport cryptography", RulePrefixes: []string{"JANUS-NET-001", "JANUS-NET-002"}, Evidence: []string{"observed TLS versions/cipher suites", "network probe scope"}},
			},
		},
		{
			FrameworkID: "nist-sp-800-57",
			Name:        "NIST SP 800-57 Key Management",
			Version:     "rev5",
			Description: "Cryptographic key strength, lifecycle and inventory expectations.",
			Controls: []ComplianceControl{
				{ControlID: "KM-STRENGTH-1", Title: "Use approved key sizes and algorithms", RulePrefixes: []string{"JANUS-PQC", "JANUS-CLASSICAL"}, Evidence: []string{"algorithm inventory with key sizes", "policy threshold configuration"}},
				{ControlID: "KM-LIFECYCLE-1", Title: "Track certificate/key lifecycle and expiry", RulePrefixes: []string{"JANUS-NET", "JANUS-CLASSICAL-003"}, Evidence: []string{"certificate health metrics", "asset scan history"}},
			},
		},
		{
			FrameworkID: "iso-27001-2022",
			Name:        "ISO/IEC 27001:2022",
			Version:     "2022",
			Description: "Annex A cryptography and configuration controls (evidence mapping only; certification is external).",
			Controls: []ComplianceControl{
				{ControlID: "A.8.24", Title: "Use of cryptography", RulePrefixes: []string{"JANUS-PQC", "JANUS-NET", "JANUS-CLASSICAL"}, Evidence: []string{"CBOM inventory", "TLS observations", "waiver register", "migration records"}},
				{ControlID: "A.8.9", Title: "Configuration management", RulePrefixes: []string{"JANUS-CLASSICAL-003", "JANUS-NET-001", "JANUS-NET-002"}, Evidence: []string{"hardcoded/weak configuration findings", "scan coverage report"}},
			},
		},
		{
			FrameworkID: "soc2",
			Name:        "SOC 2 (Trust Services Criteria)",
			Version:     "2017",
			Description: "Evidence mapping for CC6.1 cryptographic protection and CC7.1 detection/monitoring.",
			Controls: []ComplianceControl{
				{ControlID: "CC6.1", Title: "Logical access and cryptography safeguards", RulePrefixes: []string{"JANUS-PQC", "JANUS-NET", "JANUS-CLASSICAL"}, Evidence: []string{"CBOM inventory", "policy version history", "approved risk exceptions", "audit log chain verification"}},
				{ControlID: "CC7.1", Title: "Detect configuration changes and vulnerabilities", RulePrefixes: []string{"JANUS-CNSA", "JANUS-CLASSICAL", "JANUS-PQC"}, Evidence: []string{"scan history per host", "alerting route/delivery history", "audit events"}},
			},
		},
	}
}

func ruleMatchesPrefix(ruleID, prefix string) bool {
	return ruleID == prefix || strings.HasPrefix(ruleID, prefix+"-") || strings.HasPrefix(ruleID, prefix)
}

func findingMatchesRulePrefixes(f store.Finding, prefixes []string) bool {
	for _, prefix := range prefixes {
		if ruleMatchesPrefix(f.PolicyRuleID, prefix) {
			return true
		}
	}
	return false
}

// buildComplianceFrameworks evaluates every framework control for the current
// tenant posture. Active exceptions suppress findings from failure counts but
// are reported as waived; absent assets produce a gap instead of a false pass.
func buildComplianceFrameworks(overview *store.Overview, findings []store.Finding, exceptions []store.ComplianceException, now time.Time) []ComplianceFrameworkResult {
	activeFindings := 0
	for _, f := range findings {
		if strings.EqualFold(f.Status, "remediated") || strings.EqualFold(f.Status, "false_positive") || strings.EqualFold(f.Status, "accepted_risk") {
			continue
		}
		activeFindings++
	}
	packs := complianceFrameworkPacks()
	out := make([]ComplianceFrameworkResult, 0, len(packs))
	for _, pack := range packs {
		res := ComplianceFrameworkResult{ComplianceFramework: pack}
		res.Controls = []ComplianceControlResult{}
		for _, control := range pack.Controls {
			cr := ComplianceControlResult{ComplianceControl: control, Status: "pass"}
			open, waived := 0, 0
			for _, f := range findings {
				if !findingMatchesRulePrefixes(f, control.RulePrefixes) {
					continue
				}
				if strings.EqualFold(f.Status, "remediated") || strings.EqualFold(f.Status, "false_positive") || strings.EqualFold(f.Status, "accepted_risk") {
					continue
				}
				if store.ExceptionSuppresses(exceptions, f.PolicyRuleID, f.AssetRef, now) {
					waived++
					continue
				}
				open++
			}
			cr.OpenFindings = open
			cr.SuppressedByWaiver = waived
			if overview == nil || overview.Assets == 0 || activeFindings == 0 && len(findings) == 0 {
				cr.Status = "gap"
				cr.EvidenceGaps = append(cr.EvidenceGaps, "No scan evidence for managed assets in this tenant")
			} else if open > 0 {
				cr.Status = "fail"
				cr.EvidenceGaps = append(cr.EvidenceGaps, "Open findings require remediation or an approved, time-bounded exception")
			}
			if waived > 0 {
				cr.EvidenceGaps = append(cr.EvidenceGaps, "Reliance on active exceptions; attach compensating-control approval in the exception register")
			}
			res.Controls = append(res.Controls, cr)
		}
		out = append(out, res)
	}
	return out
}

func (a *API) complianceFrameworks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"frameworks": complianceFrameworkPacks(),
		"note":       "Mappings are decision-support evidence aids, not certifications. Validate control scoping and sampling with your auditor.",
	})
}

func (a *API) complianceEvidence(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	overview, err := a.store.Overview(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	findings, err := a.store.Findings(r.Context(), 1000, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	exceptions, err := a.store.ListComplianceExceptionsTenant(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	profile := a.activeProfileForTenant(r.Context())
	frameworks := buildComplianceFrameworks(overview, findings, exceptions, time.Now())
	auditValid := false
	auditChecked := 0
	if chain, err := a.store.VerifyAuditChain(r.Context()); err == nil && chain != nil {
		auditValid = chain.Valid
		auditChecked = chain.EntriesChecked
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at":   time.Now().UTC().Format(time.RFC3339),
		"tenant":         tenant,
		"policy_profile": profile.Version,
		"overview":       overview,
		"frameworks":     frameworks,
		"exceptions":     exceptions,
		"audit_chain":    map[string]any{"valid": auditValid, "entries_checked": auditChecked},
		"disclaimer":     "Evidence bundle is generated from the latest tenant-scoped scan/finding inventory; framework mappings are not third-party certifications.",
	})
}
