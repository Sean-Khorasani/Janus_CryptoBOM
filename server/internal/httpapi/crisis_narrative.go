package httpapi

import (
	"encoding/json"
	"fmt"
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

const crisisNarrativeSchemaVersion = "janus-crisis-narrative-v1"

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

func buildCrisisNarrativeEvidence(plan *crisis.Plan) (crisisNarrativeEvidence, map[string]bool) {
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

func deterministicCrisisNarrative(plan *crisis.Plan, allowed map[string]bool) (string, []string, []string, []string) {
	p := plan.Progress
	containment := "inactive"
	if plan.ContainmentPolicyVersion != "" {
		containment = "active (" + plan.ContainmentPolicyVersion + ")"
	}
	summary := crisisNarrativeClip(fmt.Sprintf(
		"%s (%s) is %s with %d open finding(s) across %d affected business service(s). Actions: %d done, %d in progress, %d blocked, %d open, %d dismissed. Containment policy is %s.",
		plan.Title, plan.Scenario.Name, plan.Status, plan.Summary.OpenFindings, plan.Summary.BusinessServicesAffected,
		p.Done, p.InProgress, p.Blocked, p.Open, p.Dismissed, containment), 1200)

	risks := []string{}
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

	steps := []string{}
	if plan.Status != crisis.PlanStatusResolved && plan.ContainmentPolicyVersion == "" {
		affected := strings.Join(plan.Scenario.AffectedAlgorithms, ", ")
		if affected == "" {
			affected = "the scenario's affected algorithms"
		}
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
	for i := range steps {
		steps[i] = crisisNarrativeClip(steps[i], 300)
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
	for i, svc := range plan.BusinessServices {
		if i >= 3 {
			break
		}
		citationOrder = append(citationOrder, "service:"+svc.BusinessService)
	}
	for i, action := range plan.Actions {
		if i >= 3 {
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
	evidence, allowed := buildCrisisNarrativeEvidence(plan)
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
		summary, risks, steps, citations := deterministicCrisisNarrative(plan, allowed)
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
		Source: resp.Source, Model: resp.Model, ReviewStatus: resp.ReviewStatus,
		Report: report, CreatedAt: now,
	}); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_NARRATIVE",
		Details: fmt.Sprintf("narrative_id=%s plan_id=%s source=%s model=%s llm_attempted=%t llm_validated=%t citations=%d injection_markers=%d fallback_reason=%s tenant=%s",
			resp.NarrativeID, plan.PlanID, resp.Source, resp.Model, resp.Guardrails.LLMAttempted, resp.Guardrails.LLMValidated,
			len(resp.Citations), resp.Guardrails.InjectionMarkerCount, resp.FallbackReason, tenant),
	})
	writeJSON(w, http.StatusOK, resp)
}
