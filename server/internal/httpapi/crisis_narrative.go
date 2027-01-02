package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/llm"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	crisisNarrativeSchemaVersion      = "janus-crisis-narrative-v1"
	crisisNarrativeAudienceExecutive  = "executive"
	crisisNarrativeAudienceTechnical  = "technical"
	crisisNarrativeAudienceRegulatory = "regulatory"
	crisisNarrativeMaxRequestBytes    = 64 << 10
)

type crisisNarrativeGuardrails struct {
	BoundedEvidence      bool   `json:"bounded_evidence"`
	MaxEvidenceBytes     int    `json:"max_evidence_bytes"`
	DLPSanitized         bool   `json:"dlp_sanitized"`
	InjectionDetected    bool   `json:"injection_detected"`
	InjectionMarkerCount int    `json:"injection_marker_count"`
	LLMAttempted         bool   `json:"llm_attempted"`
	LLMValidated         bool   `json:"llm_validated"`
	SchemaValid          bool   `json:"schema_valid"`
	CitationsValid       bool   `json:"citations_valid"`
	CitationCount        int    `json:"citation_count"`
	PromptName           string `json:"prompt_name"`
	PromptVersion        string `json:"prompt_version"`
}

type crisisNarrativeResponse struct {
	SchemaVersion        string                    `json:"schema_version"`
	NarrativeID          string                    `json:"narrative_id,omitempty"`
	PlanID               string                    `json:"plan_id"`
	GeneratedAt          time.Time                 `json:"generated_at"`
	Source               string                    `json:"source"`
	LLMUsed              bool                      `json:"llm_used"`
	AdvisoryOnly         bool                      `json:"advisory_only"`
	HumanReviewRequired  bool                      `json:"human_review_required"`
	Model                string                    `json:"model,omitempty"`
	Audience             string                    `json:"audience"`
	Edited               bool                      `json:"edited"`
	EditedBy             string                    `json:"edited_by,omitempty"`
	EditedAt             *time.Time                `json:"edited_at,omitempty"`
	EditCount            int                       `json:"edit_count"`
	ExecutiveSummary     string                    `json:"executive_summary"`
	KeyRisks             []string                  `json:"key_risks"`
	RecommendedNextSteps []string                  `json:"recommended_next_steps"`
	Citations            []string                  `json:"citations"`
	FallbackReason       string                    `json:"fallback_reason,omitempty"`
	EvidenceSHA256       string                    `json:"evidence_sha256"`
	InputHash            string                    `json:"input_hash,omitempty"`
	OutputHash           string                    `json:"output_hash,omitempty"`
	TokensIn             int                       `json:"tokens_in,omitempty"`
	TokensOut            int                       `json:"tokens_out,omitempty"`
	LatencyMS            int                       `json:"latency_ms,omitempty"`
	ReviewStatus         string                    `json:"review_status,omitempty"`
	ReviewNote           string                    `json:"review_note,omitempty"`
	ReviewedBy           string                    `json:"reviewed_by,omitempty"`
	ReviewedAt           *time.Time                `json:"reviewed_at,omitempty"`
	Guardrails           crisisNarrativeGuardrails `json:"guardrails"`
}

type crisisNarrativeService struct {
	BusinessService  string   `json:"business_service"`
	Criticality      string   `json:"criticality"`
	Owners           []string `json:"owners"`
	PriorityLevel    string   `json:"priority_level"`
	PriorityScore    int      `json:"priority_score"`
	AssetsTotal      int      `json:"assets_total"`
	AssetsAffected   int      `json:"assets_affected"`
	OpenFindings     int      `json:"open_findings"`
	CriticalFindings int      `json:"critical_findings"`
	HighFindings     int      `json:"high_findings"`
	AutoActions      int      `json:"auto_actions"`
	AssistedActions  int      `json:"assisted_actions"`
	ManualActions    int      `json:"manual_actions"`
}

type crisisNarrativeAction struct {
	ActionID         string `json:"action_id,omitempty"`
	FindingID        string `json:"finding_id"`
	Hostname         string `json:"hostname,omitempty"`
	BusinessService  string `json:"business_service"`
	Criticality      string `json:"criticality"`
	Title            string `json:"title"`
	Algorithm        string `json:"algorithm,omitempty"`
	TargetAlgorithm  string `json:"target_algorithm"`
	PriorityLevel    string `json:"priority_level"`
	PriorityScore    int    `json:"priority_score"`
	Automation       string `json:"automation"`
	Status           string `json:"status"`
	CommandID        string `json:"command_id,omitempty"`
	CaseID           string `json:"case_id,omitempty"`
	VerificationNote string `json:"verification_note,omitempty"`
}

type crisisNarrativeEvidence struct {
	SchemaVersion      string                   `json:"schema_version"`
	PlanID             string                   `json:"plan_id"`
	Audience           string                   `json:"audience"`
	Title              string                   `json:"title"`
	ScenarioID         string                   `json:"scenario_id"`
	ScenarioName       string                   `json:"scenario_name"`
	ScenarioSummary    string                   `json:"scenario_summary"`
	Severity           string                   `json:"severity"`
	Urgency            string                   `json:"urgency"`
	Status             string                   `json:"status"`
	Progress           crisis.PlanProgress      `json:"progress"`
	Summary            crisis.Summary           `json:"summary"`
	Containment        map[string]any           `json:"containment"`
	BusinessServices   []crisisNarrativeService `json:"business_services"`
	Actions            []crisisNarrativeAction  `json:"actions"`
	AllowedCitationIDs []string                 `json:"allowed_citation_ids"`
}

func crisisNarrativeClip(value string, maxRunes int) string {
	value = strings.TrimSpace(llm.SanitizeText(value))
	var b strings.Builder
	for _, r := range value {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(' ')
		case unicode.IsControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	runes := []rune(out)
	if len(runes) > maxRunes {
		out = string(runes[:maxRunes])
	}
	return out
}

func buildCrisisNarrativeEvidence(plan *crisis.Plan, audience string) (crisisNarrativeEvidence, map[string]bool) {
	allowed := map[string]bool{}
	citations := []string{}
	addCitation := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || allowed[id] {
			return
		}
		allowed[id] = true
		citations = append(citations, id)
	}
	addCitation("plan:" + plan.PlanID)
	addCitation("scenario:" + plan.Scenario.ID)
	if plan.ContainmentPolicyVersion != "" {
		addCitation("containment:" + plan.ContainmentPolicyVersion)
	}
	evidence := crisisNarrativeEvidence{
		SchemaVersion:   crisisNarrativeSchemaVersion,
		PlanID:          plan.PlanID,
		Audience:        audience,
		Title:           crisisNarrativeClip(plan.Title, 160),
		ScenarioID:      crisisNarrativeClip(plan.Scenario.ID, 64),
		ScenarioName:    crisisNarrativeClip(plan.Scenario.Name, 160),
		ScenarioSummary: crisisNarrativeClip(plan.Scenario.Summary, 400),
		Severity:        crisisNarrativeClip(plan.Scenario.Severity, 32),
		Urgency:         crisisNarrativeClip(plan.Scenario.Urgency, 32),
		Status:          crisisNarrativeClip(plan.Status, 32),
		Progress:        plan.Progress,
		Summary:         plan.Summary,
		Containment: map[string]any{
			"active":         plan.ContainmentPolicyVersion != "",
			"policy_version": crisisNarrativeClip(plan.ContainmentPolicyVersion, 128),
			"activated_by":   crisisNarrativeClip(plan.ContainmentActivatedBy, 128),
		},
		BusinessServices: []crisisNarrativeService{},
		Actions:          []crisisNarrativeAction{},
	}
	for i, svc := range plan.BusinessServices {
		if i >= 10 {
			break
		}
		owners := make([]string, 0, len(svc.Owners))
		for _, owner := range svc.Owners {
			if o := crisisNarrativeClip(owner, 64); o != "" {
				owners = append(owners, o)
			}
		}
		evidence.BusinessServices = append(evidence.BusinessServices, crisisNarrativeService{
			BusinessService: crisisNarrativeClip(svc.BusinessService, 128),
			Criticality:     crisisNarrativeClip(svc.Criticality, 32),
			Owners:          owners, PriorityLevel: svc.PriorityLevel, PriorityScore: svc.PriorityScore,
			AssetsTotal: svc.AssetsTotal, AssetsAffected: svc.AssetsAffected,
			OpenFindings: svc.OpenFindings, CriticalFindings: svc.CriticalFindings, HighFindings: svc.HighFindings,
			AutoActions: svc.AutoActions, AssistedActions: svc.AssistedActions, ManualActions: svc.ManualActions,
		})
		if svc.BusinessService != "" {
			addCitation("service:" + svc.BusinessService)
		}
	}
	for i, action := range plan.Actions {
		if i >= 20 {
			break
		}
		evidence.Actions = append(evidence.Actions, crisisNarrativeAction{
			ActionID: action.ActionID, FindingID: crisisNarrativeClip(action.FindingID, 128),
			Hostname:        crisisNarrativeClip(action.Hostname, 128),
			BusinessService: crisisNarrativeClip(action.BusinessService, 128),
			Criticality:     crisisNarrativeClip(action.Criticality, 32),
			Title:           crisisNarrativeClip(action.Title, 200),
			Algorithm:       crisisNarrativeClip(action.Algorithm, 128),
			TargetAlgorithm: crisisNarrativeClip(action.TargetAlgorithm, 200),
			PriorityLevel:   action.PriorityLevel, PriorityScore: action.PriorityScore,
			Automation: crisisNarrativeClip(action.Automation, 32), Status: crisisNarrativeClip(action.Status, 32),
			CommandID: crisisNarrativeClip(action.CommandID, 128), CaseID: crisisNarrativeClip(action.CaseID, 128),
			VerificationNote: crisisNarrativeClip(action.VerificationNote, 300),
		})
		if action.FindingID != "" {
			addCitation("finding:" + action.FindingID)
		}
		if action.ActionID != "" {
			addCitation("action:" + action.ActionID)
		}
	}
	evidence.AllowedCitationIDs = citations
	return evidence, allowed
}

func deterministicCrisisNarrative(plan *crisis.Plan, allowed map[string]bool, audience string) (string, []string, []string, []string) {
	p := plan.Progress
	containment := "inactive"
	if plan.ContainmentPolicyVersion != "" {
		containment = "active (" + plan.ContainmentPolicyVersion + ")"
	}
	affected := strings.Join(plan.Scenario.AffectedAlgorithms, ", ")
	if affected == "" {
		affected = "the scenario's affected algorithms"
	}
	summary := ""
	risks := []string{}
	steps := []string{}
	switch audience {
	case crisisNarrativeAudienceTechnical:
		summary = crisisNarrativeClip(fmt.Sprintf(
			"Technical crisis narrative for %s (%s / %s): status %s, severity %s, urgency %s, top priority %s. Affected algorithms: %s. Scope: %d open finding(s) (%d critical, %d high, %d medium, %d low, %d info) across %d affected asset(s) and %d business service(s). Actions: %d auto, %d assisted, %d manual; progress %d done, %d in progress, %d blocked, %d open, %d dismissed; %d linked command(s), %d linked case(s), %d SLA breached. Containment policy: %s.",
			plan.Title, plan.Scenario.Name, plan.Scenario.ID, plan.Status, plan.Scenario.Severity, plan.Scenario.Urgency,
			plan.Summary.TopPriorityLevel, affected, plan.Summary.OpenFindings, plan.Summary.CriticalFindings,
			plan.Summary.HighFindings, plan.Summary.MediumFindings, plan.Summary.LowFindings, plan.Summary.InfoFindings,
			plan.Summary.AssetsAffected, plan.Summary.BusinessServicesAffected, plan.Summary.AutoActions,
			plan.Summary.AssistedActions, plan.Summary.ManualActions, p.Done, p.InProgress, p.Blocked, p.Open, p.Dismissed,
			p.AutoWithCommand, p.WithCase, p.SLABreached, containment), 1200)
		for i, svc := range plan.BusinessServices {
			if i >= 5 {
				break
			}
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"%s (%s, %s priority score %d): %d open finding(s) / %d critical / %d high on %d affected asset(s); actions %d auto / %d assisted / %d manual.",
				svc.BusinessService, svc.Criticality, svc.PriorityLevel, svc.PriorityScore, svc.OpenFindings,
				svc.CriticalFindings, svc.HighFindings, svc.AssetsAffected, svc.AutoActions, svc.AssistedActions,
				svc.ManualActions), 240))
		}
		for i, action := range plan.Actions {
			if i >= 3 {
				break
			}
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"Action %s on %s (%s): %s -> %s; automation=%s, status=%s, command=%s, case=%s.",
				action.FindingID, action.Hostname, action.BusinessService, action.Algorithm, action.TargetAlgorithm,
				action.Automation, action.Status, action.CommandID, action.CaseID), 240))
		}
		if p.Blocked > 0 {
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"%d action(s) are blocked and require operator review.", p.Blocked), 240))
		}
		if p.SLABreached > 0 {
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"%d action(s) have breached their priority SLA timer.", p.SLABreached), 240))
		}
		if plan.ContainmentPolicyVersion == "" {
			risks = append(risks, "Containment policy is inactive for this crisis plan.")
		}
		if len(risks) == 0 {
			risks = append(risks, "No affected findings or business services are recorded in this plan snapshot.")
		}
		if len(risks) > 8 {
			risks = risks[:8]
		}
		if plan.Status != crisis.PlanStatusResolved && plan.ContainmentPolicyVersion == "" {
			steps = append(steps, crisisNarrativeClip(fmt.Sprintf(
				"Review the containment recommendation and activate a policy denying %s if operationally appropriate.", affected), 300))
		}
		if p.Blocked > 0 {
			steps = append(steps, "Resolve blocked actions by inspecting linked command errors, change windows and approval votes.")
		}
		if p.Open+p.InProgress > 0 {
			steps = append(steps, "Execute approved auto actions and verify linked command state before closing remaining actions.")
		}
		if plan.Summary.InFlightMigrations > 0 {
			steps = append(steps, fmt.Sprintf(
				"Correlate %d in-flight migration(s) with post-change TLS/PQC handshake and canary evidence.", plan.Summary.InFlightMigrations))
		}
		if p.AutoWithCommand < plan.Summary.AutoActions {
			steps = append(steps, "Queue or re-run approved deterministic auto actions and confirm each linked command completion.")
		}
		steps = append(steps, "Verify remediation with fresh scans and post-change TLS/PQC handshake evidence before resolving the plan.")
		if plan.Status == crisis.PlanStatusResolved {
			steps = append(steps, "Monitor for regressions and reopen the plan if new exposure is discovered.")
		}
	case crisisNarrativeAudienceRegulatory:
		verified := 0
		for _, action := range plan.Actions {
			if action.VerifiedAt != nil {
				verified++
			}
		}
		ticket := ""
		if plan.ChangeTicket != "" {
			ticket = " Change ticket: " + crisisNarrativeClip(plan.ChangeTicket, 64) + "."
		}
		summary = crisisNarrativeClip(fmt.Sprintf(
			"Regulatory disclosure narrative for %s (%s; severity %s, urgency %s, status %s). Evidence snapshot updated %s. Scope: %d business service(s), %d affected asset(s) of %d total, %d open finding(s) (%d critical, %d high). Remediation progress: %d action(s) done, %d in progress, %d blocked, %d open, %d dismissed; %d action(s) carry verification evidence; %d linked case(s) recorded. Containment policy: %s.%s",
			plan.Title, plan.Scenario.Name, plan.Scenario.Severity, plan.Scenario.Urgency, plan.Status,
			plan.UpdatedAt.UTC().Format(time.RFC3339), plan.Summary.BusinessServicesAffected, plan.Summary.AssetsAffected,
			plan.Summary.AssetsTotal, plan.Summary.OpenFindings, plan.Summary.CriticalFindings, plan.Summary.HighFindings,
			p.Done, p.InProgress, p.Blocked, p.Open, p.Dismissed, verified, p.WithCase, containment, ticket), 1200)
		for i, svc := range plan.BusinessServices {
			if i >= 5 {
				break
			}
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"Disclosure scope: %s (%s criticality, %s priority) with %d open finding(s) and %d affected asset(s).",
				svc.BusinessService, svc.Criticality, svc.PriorityLevel, svc.OpenFindings, svc.AssetsAffected), 240))
		}
		if p.Blocked > 0 {
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"%d action(s) remain blocked and are not yet remediated.", p.Blocked), 240))
		}
		if p.Open+p.InProgress+p.Blocked > 0 {
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"%d action(s) remain open, in progress or blocked without final closure.", p.Open+p.InProgress+p.Blocked), 240))
		}
		if plan.ContainmentPolicyVersion == "" {
			risks = append(risks, "Containment policy is inactive for this crisis plan.")
		}
		if plan.Summary.InFlightMigrations > 0 {
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"%d in-flight migration(s) require change-control verification evidence.", plan.Summary.InFlightMigrations), 240))
		}
		if len(risks) == 0 {
			risks = append(risks, "No open findings are recorded in this plan snapshot; retain evidence for the disclosure record.")
		}
		if len(risks) > 8 {
			risks = risks[:8]
		}
		steps = append(steps, "Preserve the plan, narrative revision history, approvals, change-ticket and audit records for regulatory review.")
		if p.Open+p.InProgress+p.Blocked > 0 {
			steps = append(steps, "Complete and verify remaining remediation actions through approved change and review controls.")
		}
		if p.Blocked > 0 {
			steps = append(steps, "Document the reason and remediation owner for each blocked action.")
		}
		steps = append(steps, "Obtain human reviewer sign-off on the final narrative before external use.")
		steps = append(steps, "Re-assess exposure after remediation and retain fresh scan and verification evidence.")
		if plan.Status == crisis.PlanStatusResolved {
			steps = append(steps, "Monitor for regressions and retain the resolved plan record for audit.")
		}
	default:
		summary = crisisNarrativeClip(fmt.Sprintf(
			"%s (%s) is %s with %d open finding(s) across %d affected business service(s). Actions: %d done, %d in progress, %d blocked, %d open, %d dismissed. Containment policy is %s.",
			plan.Title, plan.Scenario.Name, plan.Status, plan.Summary.OpenFindings, plan.Summary.BusinessServicesAffected,
			p.Done, p.InProgress, p.Blocked, p.Open, p.Dismissed, containment), 1200)
		for i, svc := range plan.BusinessServices {
			if i >= 5 {
				break
			}
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"%s (%s %s priority): %d open finding(s) (%d critical, %d high) across %d affected asset(s).",
				svc.BusinessService, svc.Criticality, svc.PriorityLevel, svc.OpenFindings,
				svc.CriticalFindings, svc.HighFindings, svc.AssetsAffected), 240))
		}
		if p.Blocked > 0 {
			risks = append(risks, crisisNarrativeClip(fmt.Sprintf(
				"%d action(s) are blocked and require operator review.", p.Blocked), 240))
		}
		if plan.ContainmentPolicyVersion == "" {
			risks = append(risks, "Containment policy is inactive for this crisis plan.")
		}
		if len(risks) == 0 {
			risks = append(risks, "No affected business services are recorded in this plan snapshot.")
		}
		if len(risks) > 8 {
			risks = risks[:8]
		}
		if plan.Status != crisis.PlanStatusResolved && plan.ContainmentPolicyVersion == "" {
			steps = append(steps, crisisNarrativeClip(
				"Review the containment recommendation and activate a policy denying "+affected+" if operationally appropriate.", 300))
		}
		if p.Blocked > 0 {
			steps = append(steps, "Resolve blocked actions by reviewing linked command errors, change windows and approvals.")
		}
		if p.Open+p.InProgress > 0 {
			steps = append(steps, "Execute or verify remaining actions through the existing approval, change-window and step-up gates.")
		}
		manualCount := 0
		for _, action := range plan.Actions {
			if action.Automation != crisis.AutomationAuto {
				manualCount++
			}
		}
		if manualCount > 0 {
			steps = append(steps, fmt.Sprintf(
				"Assign %d assisted/manual action(s) to service owners and link SOC cases for tracking.", manualCount))
		}
		steps = append(steps, "Verify remediation with fresh scans and post-change TLS/PQC handshake evidence before resolving the plan.")
		if plan.Status == crisis.PlanStatusResolved {
			steps = append(steps, "Monitor for regressions and reopen the plan if new exposure is discovered.")
		}
	}
	for i := range steps {
		steps[i] = crisisNarrativeClip(steps[i], 300)
	}
	if len(steps) == 0 {
		steps = append(steps, "Verify remediation with fresh scans and post-change TLS/PQC handshake evidence before resolving the plan.")
	}
	if len(steps) > 10 {
		steps = steps[:10]
	}

	citationOrder := []string{
		"plan:" + plan.PlanID,
		"scenario:" + plan.Scenario.ID,
	}
	if plan.ContainmentPolicyVersion != "" {
		citationOrder = append(citationOrder, "containment:"+plan.ContainmentPolicyVersion)
	}
	serviceLimit := 3
	actionLimit := 3
	if audience != crisisNarrativeAudienceExecutive {
		serviceLimit = 5
		actionLimit = 5
	}
	for i, svc := range plan.BusinessServices {
		if i >= serviceLimit {
			break
		}
		citationOrder = append(citationOrder, "service:"+svc.BusinessService)
	}
	for i, action := range plan.Actions {
		if i >= actionLimit {
			break
		}
		if action.FindingID != "" {
			citationOrder = append(citationOrder, "finding:"+action.FindingID)
		}
		if action.ActionID != "" {
			citationOrder = append(citationOrder, "action:"+action.ActionID)
		}
	}
	citations := []string{}
	seen := map[string]bool{}
	for _, id := range citationOrder {
		if allowed[id] && !seen[id] {
			seen[id] = true
			citations = append(citations, id)
		}
	}
	if len(citations) == 0 {
		citations = []string{"plan:" + plan.PlanID}
	}
	if len(citations) > 20 {
		citations = citations[:20]
	}
	return summary, risks, steps, citations
}

// parseCrisisNarrativeAudience reads the optional audience from the JSON
// request body ({"audience":"executive|technical|regulatory"}) or query string.
func parseCrisisNarrativeAudience(w http.ResponseWriter, r *http.Request) (string, bool) {
	audience := strings.TrimSpace(r.URL.Query().Get("audience"))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, crisisNarrativeMaxRequestBytes))
	if err != nil {
		writeError(w, err)
		return "", false
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed != "" {
		var req struct {
			Audience string `json:"audience"`
		}
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: expected {audience} object"})
			return "", false
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: expected a single object"})
			return "", false
		}
		if strings.TrimSpace(req.Audience) != "" {
			audience = req.Audience
		}
	}
	if audience == "" {
		audience = crisisNarrativeAudienceExecutive
	}
	audience = strings.ToLower(strings.TrimSpace(audience))
	switch audience {
	case crisisNarrativeAudienceExecutive, crisisNarrativeAudienceTechnical, crisisNarrativeAudienceRegulatory:
		return audience, true
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "audience must be executive, technical or regulatory"})
		return "", false
	}
}

// crisisPlanNarrative handles POST /api/crisis/plans/{plan_id}/narrative. It
// returns an advisory, human-reviewed narrative grounded in a bounded,
// DLP-sanitized plan snapshot. Provider output is strictly validated; on any
// error or disabled provider a deterministic narrative is returned instead.
// No plan, command, policy or notification state is changed.
func (a *API) crisisPlanNarrative(w http.ResponseWriter, r *http.Request, tenant, planID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if a.rejectDisabledFeature(w, r, "llm_analysis") {
		return
	}
	if !a.requireLLMProcessingConsent(w, r) {
		return
	}
	if !a.requireLLMDataResidency(w, r) {
		return
	}
	plan, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID)
	if !ok {
		return
	}
	audience, ok := parseCrisisNarrativeAudience(w, r)
	if !ok {
		return
	}
	evidence, allowed := buildCrisisNarrativeEvidence(plan, audience)
	evidenceJSON, err := json.Marshal(evidence)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(evidenceJSON) > llm.MaxCrisisNarrativeEvidenceBytes {
		writeError(w, fmt.Errorf("crisis narrative evidence exceeds %d bytes", llm.MaxCrisisNarrativeEvidenceBytes))
		return
	}
	actor := auditActor(r)
	now := time.Now().UTC()
	markers := llm.DetectInjection(string(evidenceJSON))
	if markers == nil {
		markers = []string{}
	}
	resp := crisisNarrativeResponse{
		SchemaVersion:        crisisNarrativeSchemaVersion,
		NarrativeID:          uuid.NewString(),
		PlanID:               plan.PlanID,
		Audience:             audience,
		GeneratedAt:          now,
		AdvisoryOnly:         true,
		HumanReviewRequired:  true,
		ReviewStatus:         "pending_review",
		KeyRisks:             []string{},
		RecommendedNextSteps: []string{},
		Citations:            []string{},
		EvidenceSHA256:       llm.HashString(string(evidenceJSON)),
		Guardrails: crisisNarrativeGuardrails{
			BoundedEvidence:      true,
			MaxEvidenceBytes:     llm.MaxCrisisNarrativeEvidenceBytes,
			DLPSanitized:         true,
			InjectionDetected:    len(markers) > 0,
			InjectionMarkerCount: len(markers),
			PromptName:           llm.CrisisNarrativePromptName,
			PromptVersion:        llm.CrisisNarrativePromptVersion,
		},
	}
	svc := a.llmServiceForTenant(r.Context(), tenant)
	if svc.IsEnabled() {
		resp.Guardrails.LLMAttempted = true
		result, lerr := svc.GenerateCrisisNarrative(r.Context(), evidenceJSON, actor)
		if lerr != nil {
			slog.Warn("crisis narrative LLM failed; using deterministic fallback",
				"plan_id", plan.PlanID, "tenant", tenant, "error", lerr)
			resp.FallbackReason = "llm_error"
		} else {
			resp.Source = "llm"
			resp.LLMUsed = true
			resp.Model = result.Model
			resp.ExecutiveSummary = result.ExecutiveSummary
			resp.KeyRisks = result.KeyRisks
			resp.RecommendedNextSteps = result.RecommendedNextSteps
			resp.Citations = result.Citations
			resp.InputHash = result.InputHash
			resp.OutputHash = result.OutputHash
			resp.TokensIn = result.TokensIn
			resp.TokensOut = result.TokensOut
			resp.LatencyMS = result.LatencyMS
			resp.Guardrails.LLMValidated = true
			resp.Guardrails.SchemaValid = true
			resp.Guardrails.CitationsValid = true
			resp.Guardrails.InjectionDetected = result.InjectionDetected
			resp.Guardrails.InjectionMarkerCount = len(result.InjectionMarkers)
		}
	} else {
		resp.FallbackReason = "llm_disabled"
	}
	if !resp.LLMUsed {
		summary, risks, steps, citations := deterministicCrisisNarrative(plan, allowed, audience)
		resp.Source = "deterministic_fallback"
		if resp.FallbackReason == "" {
			resp.FallbackReason = "llm_disabled"
		}
		resp.ExecutiveSummary = summary
		resp.KeyRisks = risks
		resp.RecommendedNextSteps = steps
		resp.Citations = citations
		resp.Guardrails.SchemaValid = true
		resp.Guardrails.CitationsValid = true
	}
	resp.Guardrails.CitationCount = len(resp.Citations)
	report, err := json.Marshal(resp)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.CreateCrisisNarrative(r.Context(), &store.CrisisNarrativeRecord{
		NarrativeID: resp.NarrativeID, TenantID: tenant, PlanID: plan.PlanID, CreatedBy: actor,
		Source: resp.Source, Model: resp.Model, Audience: resp.Audience, ReviewStatus: resp.ReviewStatus,
		Report: report, CreatedAt: now,
	}); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_NARRATIVE",
		Details: fmt.Sprintf("narrative_id=%s plan_id=%s audience=%s source=%s model=%s llm_attempted=%t llm_validated=%t citations=%d injection_markers=%d fallback_reason=%s tenant=%s",
			resp.NarrativeID, plan.PlanID, resp.Audience, resp.Source, resp.Model, resp.Guardrails.LLMAttempted, resp.Guardrails.LLMValidated,
			len(resp.Citations), resp.Guardrails.InjectionMarkerCount, resp.FallbackReason, tenant),
	})
	writeJSON(w, http.StatusOK, resp)
}
