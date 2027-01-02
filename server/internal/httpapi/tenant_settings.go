package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

var (
	hexColorPattern   = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	dataRegionPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

// validateTenantSettings validates branding/support/quota fields and normalizes
// whitespace. Returns a user-facing error string on validation failure.
func validateTenantSettings(s *store.TenantSettings) string {
	s.DisplayName = strings.TrimSpace(s.DisplayName)
	s.PrimaryColor = strings.TrimSpace(s.PrimaryColor)
	s.SupportEmail = strings.TrimSpace(s.SupportEmail)
	s.SupportURL = strings.TrimSpace(s.SupportURL)
	s.LegalHoldReason = strings.TrimSpace(s.LegalHoldReason)
	s.DataRegion = strings.TrimSpace(s.DataRegion)
	if s.DataRegion != "" && !dataRegionPattern.MatchString(s.DataRegion) {
		return "data_region must be 1-64 characters of letters, digits, _, ., : or -"
	}
	if len(s.LegalHoldReason) > 256 {
		return "legal_hold_reason must be at most 256 characters"
	}
	if s.LegalHold {
		if s.LegalHoldReason == "" {
			return "legal_hold_reason is required when legal_hold is enabled"
		}
	} else {
		s.LegalHoldReason = ""
	}
	if len(s.DisplayName) > 120 {
		return "display_name must be at most 120 characters"
	}
	if s.PrimaryColor == "" {
		s.PrimaryColor = "#11845b"
	}
	if !hexColorPattern.MatchString(s.PrimaryColor) {
		return "primary_color must be a #RRGGBB hex color"
	}
	if len(s.SupportEmail) > 254 || (s.SupportEmail != "" && (!strings.Contains(s.SupportEmail, "@") || strings.ContainsAny(s.SupportEmail, " \t\r\n"))) {
		return "support_email must be a valid email address (max 254 chars)"
	}
	if s.SupportURL != "" {
		if len(s.SupportURL) > 512 {
			return "support_url must be at most 512 characters"
		}
		if err := netguard.ValidateURL(s.SupportURL); err != nil {
			return "support_url: " + err.Error()
		}
	}
	if s.MaxAPITokens < 0 || s.MaxAPITokens > 10000 {
		return "max_api_tokens must be between 0 and 10000 (0 = unlimited)"
	}
	if s.MaxLocalUsers < 0 || s.MaxLocalUsers > 10000 {
		return "max_local_users must be between 0 and 10000 (0 = unlimited)"
	}
	if s.APIRateLimitPerMinute < 0 || s.APIRateLimitPerMinute > 100000 {
		return "api_rate_limit_per_minute must be between 0 and 100000 (0 = global per-IP limit only)"
	}
	return ""
}

// tenantSettings handles GET/PUT /api/tenant/settings for the caller's tenant.
// GET is available to any authenticated caller; PUT requires admin (route gate).
func (a *API) tenantSettings(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		s, err := a.store.GetTenantSettings(r.Context(), tenant)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		if s == nil {
			s = store.DefaultTenantSettings(tenant)
		}
		s.TenantID = tenant
		writeJSON(w, http.StatusOK, s)
	case http.MethodPut:
		if !isAdminRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "changing tenant settings requires admin role"})
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<15))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		var s store.TenantSettings
		if err := json.Unmarshal(raw, &s); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw, &fields)
		_, hasConsent := fields["consent_llm_processing"]
		_, hasRegion := fields["data_region"]
		_, hasBinary := fields["consent_binary_analysis"]
		_, hasMemory := fields["consent_memory_scraping"]
		_, hasEnforceMaint := fields["enforce_maintenance_windows"]
		_, hasRequireChangeTicket := fields["require_change_ticket"]
		_, hasRateLimit := fields["api_rate_limit_per_minute"]
		if !hasConsent || !hasRegion || !hasBinary || !hasMemory || !hasEnforceMaint || !hasRequireChangeTicket || !hasRateLimit {
			existing, gerr := a.store.GetTenantSettings(r.Context(), tenant)
			if gerr == nil && existing != nil {
				if !hasConsent {
					s.ConsentLLMProcessing = existing.ConsentLLMProcessing
				}
				if !hasRegion {
					s.DataRegion = existing.DataRegion
				}
				if !hasBinary {
					s.ConsentBinaryAnalysis = existing.ConsentBinaryAnalysis
				}
				if !hasMemory {
					s.ConsentMemoryScraping = existing.ConsentMemoryScraping
				}
				if !hasEnforceMaint {
					s.EnforceMaintenanceWindows = existing.EnforceMaintenanceWindows
				}
				if !hasRequireChangeTicket {
					s.RequireChangeTicket = existing.RequireChangeTicket
				}
				if !hasRateLimit {
					s.APIRateLimitPerMinute = existing.APIRateLimitPerMinute
				}
			} else {
				if !hasConsent {
					s.ConsentLLMProcessing = true
				}
				if !hasBinary {
					s.ConsentBinaryAnalysis = true
				}
				if !hasMemory {
					s.ConsentMemoryScraping = true
				}
			}
		}
		if msg := validateTenantSettings(&s); msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		s.TenantID = tenant
		if err := a.store.UpsertTenantSettings(r.Context(), tenant, &s, actor); err != nil {
			writeError(w, err)
			return
		}
		details := "display_name=" + s.DisplayName + " max_api_tokens=" + intStr(int64(s.MaxAPITokens)) +
			" max_local_users=" + intStr(int64(s.MaxLocalUsers)) +
			" api_rate_limit_per_minute=" + intStr(int64(s.APIRateLimitPerMinute)) +
			" legal_hold=" + strconv.FormatBool(s.LegalHold)
		if s.LegalHold {
			details += " legal_hold_reason=" + s.LegalHoldReason
		}
		details += " data_region=" + s.DataRegion + " consent_llm_processing=" + strconv.FormatBool(s.ConsentLLMProcessing) +
			" consent_binary_analysis=" + strconv.FormatBool(s.ConsentBinaryAnalysis) +
			" consent_memory_scraping=" + strconv.FormatBool(s.ConsentMemoryScraping) +
			" enforce_maintenance_windows=" + strconv.FormatBool(s.EnforceMaintenanceWindows) +
			" require_change_ticket=" + strconv.FormatBool(s.RequireChangeTicket)
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "TENANT_SETTINGS_UPDATE",
			Details:  details,
		})
		writeJSON(w, http.StatusOK, s)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// tenantSettingsForHost resolves the owning tenant for an agent host and loads
// its consent settings; nil means defaults apply.
func (a *API) tenantSettingsForHost(ctx context.Context, hostUUID string) *store.TenantSettings {
	tenant := ""
	if owner, err := a.store.AssetTenant(ctx, hostUUID); err == nil {
		tenant = owner
	}
	if tenant == "" {
		tenant = "default"
	}
	settings, err := a.store.GetTenantSettings(ctx, tenant)
	if err != nil || settings == nil {
		return nil
	}
	return settings
}

// applyHostConsentToScanConfig forces opt-in scan capabilities off when their
// tenant consent is disabled.
func applyHostConsentToScanConfig(cfg *store.AgentScanConfig, settings *store.TenantSettings) {
	if cfg == nil || settings == nil {
		return
	}
	if !settings.ConsentBinaryAnalysis {
		cfg.EnableBinaryAnalysis = false
	}
	if !settings.ConsentMemoryScraping {
		cfg.EnableProcessMemoryScraping = false
	}
}

// llmDataResidencyViolation compares the tenant's declared data_region with
// the effective LLM provider_region whenever LLM processing is configured.
// Missing settings or unconfigured/disabled LLM processing do not restrict
// routing because no provider call is possible.
func (a *API) llmDataResidencyViolation(ctx context.Context, tenant string) (dataRegion, providerRegion string, violated bool) {
	settings, err := a.store.GetTenantSettings(ctx, tenant)
	if err != nil || settings == nil || settings.DataRegion == "" {
		return "", "", false
	}
	eff, _, _, cfgErr := a.effectiveLLMConfigForTenant(ctx, tenant)
	if cfgErr != nil && (eff.BaseURL == "" || eff.CapabilityMode == "disabled") {
		return "", "", false
	}
	if eff.BaseURL == "" || eff.CapabilityMode == "disabled" {
		return "", "", false
	}
	providerRegion = strings.TrimSpace(eff.ProviderRegion)
	if strings.EqualFold(providerRegion, settings.DataRegion) {
		return "", "", false
	}
	return settings.DataRegion, providerRegion, true
}

// requireLLMDataResidency enforces the tenant's declared data_region against
// the effective LLM provider_region for LLM HTTP endpoints.
func (a *API) requireLLMDataResidency(w http.ResponseWriter, r *http.Request) bool {
	dataRegion, providerRegion, violated := a.llmDataResidencyViolation(r.Context(), TenantFromContext(r.Context()))
	if !violated {
		return true
	}
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error":           "LLM provider region does not match tenant data_region",
		"code":            "data_residency_mismatch",
		"data_region":     dataRegion,
		"provider_region": providerRegion,
	})
	return false
}

// requireLLMProcessingConsent enforces the tenant's privacy consent registry
// for LLM evidence processing. Missing settings default to allowed.
func (a *API) requireLLMProcessingConsent(w http.ResponseWriter, r *http.Request) bool {
	settings, err := a.store.GetTenantSettings(r.Context(), TenantFromContext(r.Context()))
	if err == nil && settings != nil && !settings.ConsentLLMProcessing {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "LLM evidence processing consent is disabled for this tenant",
			"code":  "consent_required",
		})
		return false
	}
	return true
}
