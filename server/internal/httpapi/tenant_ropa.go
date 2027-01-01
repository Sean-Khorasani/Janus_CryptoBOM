package httpapi

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type ropaActivity struct {
	Name           string   `json:"name"`
	Purpose        string   `json:"purpose"`
	DataCategories []string `json:"data_categories"`
	LawfulBasis    string   `json:"lawful_basis"`
	Retention      string   `json:"retention"`
	Recipients     []string `json:"recipients"`
	Controls       []string `json:"controls"`
	Active         bool     `json:"active"`
}

type ropaConsent struct {
	LLMProcessing  bool `json:"llm_processing"`
	BinaryAnalysis bool `json:"binary_analysis"`
	MemoryScraping bool `json:"memory_scraping"`
}

type ropaResponse struct {
	SchemaVersion   string            `json:"schema_version"`
	TenantID        string            `json:"tenant_id"`
	GeneratedAt     time.Time         `json:"generated_at"`
	DataRegion      string            `json:"data_region,omitempty"`
	LegalHold       bool              `json:"legal_hold"`
	LegalHoldReason string            `json:"legal_hold_reason,omitempty"`
	Retention       map[string]any    `json:"retention"`
	Consent         ropaConsent       `json:"consent"`
	LLMProcessor    map[string]any    `json:"llm_processor"`
	Activities      []ropaActivity    `json:"processing_activities"`
	DSAREndpoints   map[string]string `json:"dsar_endpoints"`
	Notes           string            `json:"notes"`
}

// tenantROPA handles GET /api/tenant/ropa: a machine-readable Record of
// Processing Activities for the caller tenant. It summarizes governance
// settings, consent, retention, processors and DSAR endpoints without returning
// any secret values.
func (a *API) tenantROPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	settings, err := a.store.GetTenantSettings(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	if settings == nil {
		settings = store.DefaultTenantSettings(tenant)
	}
	retention, err := a.store.GetRetentionPolicyForTenant(r.Context(), tenant)
	if err != nil {
		// Some store test doubles don't implement per-tenant retention; fall back
		// to the global policy when available rather than failing the ROPA report.
		retention, err = a.store.GetRetentionPolicy(r.Context())
	}
	retentionDays := 0
	autoPurge := false
	if err == nil && retention != nil {
		retentionDays = retention.RetentionDays
		autoPurge = retention.AutoPurge
	}
	llmProcessor := map[string]any{
		"configured": false,
		"source":     "none",
		"active":     false,
		"provider":   "",
		"models":     []string{},
		"consent":    settings.ConsentLLMProcessing,
	}
	providerHost := ""
	llmActive := false
	modelList := []string{}
	{
		eff, source := a.effectiveTenantLLMSummary(r.Context(), tenant)
		active := eff.BaseURL != "" && eff.APIKey() != "" && eff.CapabilityMode != "disabled" && settings.ConsentLLMProcessing && a.tenantFeatureEnabled(r.Context(), "llm_analysis")
		llmActive = active
		if parsed, perr := url.Parse(eff.BaseURL); perr == nil && parsed.Hostname() != "" {
			providerHost = parsed.Hostname()
		}
		if eff.ModelAnalysis != "" {
			modelList = append(modelList, eff.ModelAnalysis)
		}
		if eff.ModelRemediation != "" && eff.ModelRemediation != eff.ModelAnalysis {
			modelList = append(modelList, eff.ModelRemediation)
		}
		llmProcessor["configured"] = eff.BaseURL != "" && eff.APIKey() != ""
		llmProcessor["source"] = source
		llmProcessor["active"] = active
		llmProcessor["provider"] = providerHost
		llmProcessor["models"] = modelList
		llmProcessor["capability_mode"] = eff.CapabilityMode
		llmProcessor["consent"] = settings.ConsentLLMProcessing
	}

	recipients := []string{"tenant operators and administrators", "configured SIEM/webhook destinations"}
	activities := []ropaActivity{
		{
			Name:    "agent_discovery_telemetry",
			Purpose: "Cryptographic inventory, post-quantum posture assessment and migration tracking",
			DataCategories: []string{
				"asset identity and observed network metadata",
				"cryptographic components, algorithms and findings",
				"scan progress, counts and agent diagnostics",
			},
			LawfulBasis: "contract and legitimate security interests",
			Retention:   fmt.Sprintf("%d days (auto-purge %t)", retentionDays, autoPurge),
			Recipients:  recipients,
			Controls: []string{
				"tenant row-level isolation",
				"agent authentication and host binding",
				"signed migration commands with rollback",
				"retention purge and legal-hold controls",
			},
			Active: true,
		},
		{
			Name:    "llm_advisory_analysis",
			Purpose: "Optional advisory finding triage and remediation suggestion generation",
			DataCategories: []string{
				"bounded finding evidence (metadata and clipped context)",
				"provider request/response provenance hashes and token usage",
			},
			LawfulBasis: "tenant consent and legitimate security interests",
			Retention:   "analysis job/provenance records follow tenant retention and DSAR rules",
			Recipients:  []string{"configured LLM provider"},
			Controls: []string{
				"bounded evidence only",
				"deterministic DLP redaction before provider calls",
				"prompt-injection quarantine and schema validation",
				"token quota budgets and human approval gates",
				"tenant consent flag consent_llm_processing",
			},
			Active: llmActive,
		},
		{
			Name:    "identity_and_audit",
			Purpose: "Authentication, authorization, session management and tamper-evident audit",
			DataCategories: []string{
				"local user account metadata, role and MFA state",
				"API/enrollment token metadata and agent credential metadata",
				"hash-chained audit events and login attempts",
			},
			LawfulBasis: "contract, legal obligation and legitimate security interests",
			Retention:   "account lifetime; audit logs are append-only and retained per policy",
			Recipients:  []string{"tenant administrators", "identity provider when OIDC/SCIM is configured"},
			Controls: []string{
				"bcrypt password hashing; TOTP MFA; session revocation",
				"scoped hashed API tokens and tenant-scoped audit logs",
				"no secret values returned by APIs",
			},
			Active: true,
		},
		{
			Name:    "reporting_and_exports",
			Purpose: "Dashboards, analytics snapshots, scheduled reports and asynchronous exports",
			DataCategories: []string{
				"aggregated posture metrics, findings and component inventory",
				"scheduled report and export job metadata/artifacts",
			},
			LawfulBasis: "contract and legitimate security interests",
			Retention:   "export artifacts pruned after 7 days; report schedules follow tenant retention",
			Recipients:  []string{"configured report/webhook destinations"},
			Controls: []string{
				"SSRF-safe webhook validation and HMAC signing",
				"secret fields masked and stripped from DSAR exports",
			},
			Active: true,
		},
		{
			Name:    "agent_binary_and_memory_analysis",
			Purpose: "Optional binary inspection and opt-in process-memory collection",
			DataCategories: []string{
				"binary cryptographic metadata (imports, symbols, algorithms)",
				"process-memory cryptographic evidence when enabled",
			},
			LawfulBasis: "tenant consent",
			Retention:   "telemetry follows tenant retention",
			Recipients:  []string{"tenant control plane only"},
			Controls: []string{
				"tenant consent flags consent_binary_analysis and consent_memory_scraping",
				"agent remote-config GET forces disabled capabilities off and PUT rejects with consent_required",
			},
			Active: settings.ConsentBinaryAnalysis || settings.ConsentMemoryScraping,
		},
	}
	if providerHost == "" {
		llmProcessor["provider"] = ""
	}
	resp := ropaResponse{
		SchemaVersion:   "janus-ropa-v1",
		TenantID:        tenant,
		GeneratedAt:     time.Now().UTC(),
		DataRegion:      settings.DataRegion,
		LegalHold:       settings.LegalHold,
		LegalHoldReason: settings.LegalHoldReason,
		Retention: map[string]any{
			"retention_days": retentionDays,
			"auto_purge":     autoPurge,
		},
		Consent: ropaConsent{
			LLMProcessing:  settings.ConsentLLMProcessing,
			BinaryAnalysis: settings.ConsentBinaryAnalysis,
			MemoryScraping: settings.ConsentMemoryScraping,
		},
		LLMProcessor: llmProcessor,
		Activities:   activities,
		DSAREndpoints: map[string]string{
			"export":          "/api/tenant/data-export",
			"erase":           "/api/tenant/data",
			"settings":        "/api/tenant/settings",
			"security_health": "/api/admin/security-health",
		},
		Notes: "Generated from live tenant configuration; contains no secret values. Retain this record with your privacy documentation and review after configuration changes.",
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="janus-tenant-%s-ropa.json"`, tenant))
	writeJSON(w, http.StatusOK, resp)
}
