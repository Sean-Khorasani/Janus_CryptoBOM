package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/llm"
	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

// Tenant-scoped LLM configuration (JT-041/JT-049): admins can register a
// per-tenant provider URL, encrypted API key, models, capability mode and
// rate/token budgets. Requests and batch workers resolve the tenant config
// when present, otherwise they fall back to the server env LLM config.

// tenantLLMConfigStore is an optional store capability (implemented by the
// PostgreSQL store) so narrow test doubles embedding store.Store continue to
// work without implementing tenant LLM persistence.
type tenantLLMConfigStore interface {
	GetTenantLLMConfig(ctx context.Context, tenantID string) (*store.TenantLLMConfig, error)
	UpsertTenantLLMConfig(ctx context.Context, tenantID string, c *store.TenantLLMConfig, updatedBy string) error
	DeleteTenantLLMConfig(ctx context.Context, tenantID string) error
}

type tenantLLMConfigResponse struct {
	store.TenantLLMConfig
	APIKeyConfigured bool   `json:"api_key_configured"`
	ConfigSource     string `json:"config_source"`
}

type tenantLLMConfigRequest struct {
	Enabled                 bool    `json:"enabled"`
	CapabilityMode          string  `json:"capability_mode"`
	BaseURL                 string  `json:"base_url"`
	APIKey                  string  `json:"api_key"`
	ClearAPIKey             bool    `json:"clear_api_key"`
	ModelAnalysis           string  `json:"model_analysis"`
	ModelRemediation        string  `json:"model_remediation"`
	MaxRequestsPerMinute    int     `json:"max_requests_per_minute"`
	MaxTokensPerRequest     int     `json:"max_tokens_per_request"`
	MaxTokensPerDay         int     `json:"max_tokens_per_day"`
	MaxTokensPerUserPerDay  int     `json:"max_tokens_per_user_per_day"`
	InputCostPerMillionUSD  float64 `json:"input_cost_per_million_usd"`
	OutputCostPerMillionUSD float64 `json:"output_cost_per_million_usd"`
	MaxCostUSDPerDay        float64 `json:"max_cost_usd_per_day"`
	MaxCostUSDPerUserPerDay float64 `json:"max_cost_usd_per_user_per_day"`
	AirGapped               bool    `json:"air_gapped"`
	ProviderRegion          string  `json:"provider_region"`
	TimeoutSeconds          int     `json:"timeout_seconds"`
}

func validTenantLLMCapabilityMode(mode string) bool {
	switch mode {
	case "disabled", "analysis_only", "suggest_remediation":
		return true
	default:
		return false
	}
}

func maskTenantLLMConfig(c *store.TenantLLMConfig, source string) tenantLLMConfigResponse {
	if c == nil {
		return tenantLLMConfigResponse{ConfigSource: source}
	}
	return tenantLLMConfigResponse{
		TenantLLMConfig:  *c,
		APIKeyConfigured: c.APIKeyCiphertext != "",
		ConfigSource:     source,
	}
}

func envLLMConfigForTenant(base config.LLMConfig, tenant string) store.TenantLLMConfig {
	mode := base.CapabilityMode
	if mode == "" {
		mode = "analysis_only"
	}
	enabled := mode != "disabled" && base.BaseURL != "" && base.APIKey() != ""
	timeout := base.TimeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}
	return store.TenantLLMConfig{
		TenantID:                tenant,
		Enabled:                 enabled,
		CapabilityMode:          mode,
		BaseURL:                 base.BaseURL,
		ModelAnalysis:           base.ModelAnalysis,
		ModelRemediation:        base.ModelRemediation,
		MaxRequestsPerMinute:    base.MaxRequestsPerMinute,
		MaxTokensPerRequest:     base.MaxTokensPerRequest,
		MaxTokensPerDay:         base.MaxTokensPerDay,
		MaxTokensPerUserPerDay:  base.MaxTokensPerUserPerDay,
		InputCostPerMillionUSD:  base.InputCostPerMillionUSD,
		OutputCostPerMillionUSD: base.OutputCostPerMillionUSD,
		MaxCostUSDPerDay:        base.MaxCostUSDPerDay,
		MaxCostUSDPerUserPerDay: base.MaxCostUSDPerUserPerDay,
		AirGapped:               base.AirGapped,
		ProviderRegion:          base.ProviderRegion,
		TimeoutSeconds:          timeout,
	}
}

// effectiveLLMConfigForTenant resolves the effective LLM config and source
// ("tenant" or "env"). A tenant row, even a disabled one, overrides env.
func (a *API) effectiveLLMConfigForTenant(ctx context.Context, tenant string) (config.LLMConfig, string, bool, error) {
	base := a.cfg.LLM
	base.TenantID = tenant
	llmStore, ok := a.store.(tenantLLMConfigStore)
	if a.store == nil || !ok {
		return base, "env", false, nil
	}
	c, err := llmStore.GetTenantLLMConfig(ctx, tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return base, "env", false, nil
		}
		return base, "env", false, err
	}
	if c == nil {
		return base, "env", false, nil
	}
	merged := base
	merged.APIKeyFile = ""
	merged.APIKeyEnv = ""
	merged.APIKeyValue = ""
	merged.BaseURL = strings.TrimRight(c.BaseURL, "/")
	merged.CapabilityMode = c.CapabilityMode
	if merged.CapabilityMode == "" {
		merged.CapabilityMode = "disabled"
	}
	merged.Enabled = c.Enabled
	if c.ModelAnalysis != "" {
		merged.ModelAnalysis = c.ModelAnalysis
	}
	if c.ModelRemediation != "" {
		merged.ModelRemediation = c.ModelRemediation
	}
	if c.TimeoutSeconds > 0 {
		merged.TimeoutSeconds = c.TimeoutSeconds
	}
	merged.MaxRequestsPerMinute = c.MaxRequestsPerMinute
	merged.MaxTokensPerRequest = c.MaxTokensPerRequest
	merged.MaxTokensPerDay = c.MaxTokensPerDay
	merged.MaxTokensPerUserPerDay = c.MaxTokensPerUserPerDay
	merged.InputCostPerMillionUSD = c.InputCostPerMillionUSD
	merged.OutputCostPerMillionUSD = c.OutputCostPerMillionUSD
	merged.MaxCostUSDPerDay = c.MaxCostUSDPerDay
	merged.MaxCostUSDPerUserPerDay = c.MaxCostUSDPerUserPerDay
	merged.AirGapped = c.AirGapped
	if strings.TrimSpace(c.ProviderRegion) != "" {
		merged.ProviderRegion = strings.TrimSpace(c.ProviderRegion)
	}
	merged.TenantID = tenant
	if !c.Enabled {
		merged.CapabilityMode = "disabled"
		merged.BaseURL = ""
		return merged, "tenant", true, nil
	}
	if c.APIKeyCiphertext == "" && !c.AirGapped {
		merged.CapabilityMode = "disabled"
		return merged, "tenant", true, errors.New("tenant LLM API key is not configured")
	}
	if c.AirGapped {
		if err := netguard.ValidateLocalURL(merged.BaseURL); err != nil {
			merged.CapabilityMode = "disabled"
			return merged, "tenant", true, fmt.Errorf("air-gapped LLM base URL rejected: %w", err)
		}
	}
	if c.APIKeyCiphertext == "" {
		merged.APIKeyValue = ""
		return merged, "tenant", true, nil
	}
	plain, err := decryptTenantSecret(a.tenantSecretKey(), c.APIKeyCiphertext)
	if err != nil {
		merged.CapabilityMode = "disabled"
		return merged, "tenant", true, fmt.Errorf("decrypt tenant LLM API key: %w", err)
	}
	merged.APIKeyValue = plain
	return merged, "tenant", true, nil
}

func (a *API) invalidateTenantLLMService(tenant string) {
	a.llmMu.Lock()
	delete(a.llmTenantSvcs, tenant)
	a.llmMu.Unlock()
}

// llmServiceForTenant returns the per-tenant LLM service when the tenant has a
// configuration row, otherwise the process-wide env-based service. Disabled or
// unreadable tenant configs fail closed (disabled service).
func (a *API) llmServiceForTenant(ctx context.Context, tenant string) *llm.Service {
	if tenant == "" {
		tenant = config.DefaultTenant
	}
	if _, ok := a.store.(tenantLLMConfigStore); a.store == nil || !ok {
		return a.llmService()
	}
	effective, source, _, err := a.effectiveLLMConfigForTenant(ctx, tenant)
	if err != nil {
		slog.Warn("tenant LLM config unusable; failing closed", "tenant", tenant, "error", err)
	}
	effective.TenantID = tenant
	a.llmMu.Lock()
	if svc := a.llmTenantSvcs[tenant]; svc != nil {
		a.llmMu.Unlock()
		return svc
	}
	cfg := a.cfg
	cfg.LLM = effective
	svc := llm.NewService(a.store, cfg)
	if a.llmTenantSvcs == nil {
		a.llmTenantSvcs = map[string]*llm.Service{}
	}
	a.llmTenantSvcs[tenant] = svc
	a.llmMu.Unlock()
	_ = source
	return svc
}

func (a *API) tenantLLMConfig(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	llmStore, ok := a.store.(tenantLLMConfigStore)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "tenant LLM configuration store is unavailable"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		c, err := llmStore.GetTenantLLMConfig(r.Context(), tenant)
		if err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				writeError(w, err)
				return
			}
			// No tenant override: report the effective env configuration (without secrets).
			envCfg := envLLMConfigForTenant(a.cfg.LLM, tenant)
			resp := maskTenantLLMConfig(&envCfg, "env")
			resp.APIKeyConfigured = a.cfg.LLM.APIKey() != ""
			writeJSON(w, http.StatusOK, resp)
			return
		}
		writeJSON(w, http.StatusOK, maskTenantLLMConfig(c, "tenant"))
	case http.MethodPut, http.MethodPost:
		if !isAdminRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "changing tenant LLM configuration requires admin role"})
			return
		}
		var req tenantLLMConfigRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		mode := strings.ToLower(strings.TrimSpace(req.CapabilityMode))
		if mode == "" {
			mode = "analysis_only"
		}
		if !validTenantLLMCapabilityMode(mode) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "capability_mode must be disabled, analysis_only or suggest_remediation"})
			return
		}
		if req.MaxRequestsPerMinute < 0 || req.MaxRequestsPerMinute > 10000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_requests_per_minute must be between 0 and 10000"})
			return
		}
		if req.MaxTokensPerRequest < 0 || req.MaxTokensPerRequest > 1000000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_tokens_per_request must be between 0 and 1000000"})
			return
		}
		if req.MaxTokensPerDay < 0 || req.MaxTokensPerDay > 100000000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_tokens_per_day must be between 0 and 100000000"})
			return
		}
		if req.MaxTokensPerUserPerDay < 0 || req.MaxTokensPerUserPerDay > 100000000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_tokens_per_user_per_day must be between 0 and 100000000"})
			return
		}
		validCost := func(v float64) bool {
			return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 1000000
		}
		if !validCost(req.InputCostPerMillionUSD) || !validCost(req.OutputCostPerMillionUSD) || !validCost(req.MaxCostUSDPerDay) || !validCost(req.MaxCostUSDPerUserPerDay) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cost fields must be between 0 and 1000000"})
			return
		}
		if req.MaxCostUSDPerDay > 0 && req.InputCostPerMillionUSD <= 0 && req.OutputCostPerMillionUSD <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_cost_usd_per_day requires input_cost_per_million_usd or output_cost_per_million_usd"})
			return
		}
		if req.MaxCostUSDPerUserPerDay > 0 && req.InputCostPerMillionUSD <= 0 && req.OutputCostPerMillionUSD <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_cost_usd_per_user_per_day requires input_cost_per_million_usd or output_cost_per_million_usd"})
			return
		}
		timeout := req.TimeoutSeconds
		if timeout == 0 {
			timeout = a.cfg.LLM.TimeoutSeconds
			if timeout <= 0 {
				timeout = 30
			}
		}
		if timeout < 5 || timeout > 300 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "timeout_seconds must be between 5 and 300"})
			return
		}
		baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
		if baseURL != "" {
			if req.AirGapped {
				if err := netguard.ValidateLocalURL(baseURL); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "base_url (air_gapped): " + err.Error()})
					return
				}
			} else if err := netguard.ValidateURL(baseURL); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "base_url: " + err.Error()})
				return
			}
		}
		providerRegion := strings.TrimSpace(req.ProviderRegion)
		if providerRegion != "" && !dataRegionPattern.MatchString(providerRegion) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provider_region must be 1-64 characters of letters, digits, _, ., : or -"})
			return
		}
		existing, _ := llmStore.GetTenantLLMConfig(r.Context(), tenant)
		ciphertext := ""
		if existing != nil {
			ciphertext = existing.APIKeyCiphertext
		}
		apiKeyRotated := false
		if req.ClearAPIKey {
			ciphertext = ""
			apiKeyRotated = true
		} else if key := strings.TrimSpace(req.APIKey); key != "" {
			if len(key) > 4096 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "api_key is too long"})
				return
			}
			enc, err := encryptTenantSecret(a.tenantSecretKey(), key)
			if err != nil {
				writeError(w, err)
				return
			}
			ciphertext = enc
			apiKeyRotated = true
		}
		effectiveEnabled := req.Enabled && mode != "disabled"
		if effectiveEnabled {
			if baseURL == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "base_url is required when LLM is enabled"})
				return
			}
			if ciphertext == "" && !req.AirGapped {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "api_key is required when LLM is enabled"})
				return
			}
		}
		modelAnalysis := strings.TrimSpace(req.ModelAnalysis)
		if modelAnalysis == "" && existing != nil {
			modelAnalysis = existing.ModelAnalysis
		}
		if modelAnalysis == "" {
			modelAnalysis = a.cfg.LLM.ModelAnalysis
		}
		if modelAnalysis == "" {
			modelAnalysis = "gpt-4o-mini"
		}
		modelRemediation := strings.TrimSpace(req.ModelRemediation)
		if modelRemediation == "" && existing != nil {
			modelRemediation = existing.ModelRemediation
		}
		if modelRemediation == "" {
			modelRemediation = a.cfg.LLM.ModelRemediation
		}
		if modelRemediation == "" {
			modelRemediation = "gpt-4o"
		}
		c := &store.TenantLLMConfig{
			TenantID:                tenant,
			Enabled:                 effectiveEnabled,
			CapabilityMode:          mode,
			BaseURL:                 baseURL,
			APIKeyCiphertext:        ciphertext,
			ModelAnalysis:           modelAnalysis,
			ModelRemediation:        modelRemediation,
			MaxRequestsPerMinute:    req.MaxRequestsPerMinute,
			MaxTokensPerRequest:     req.MaxTokensPerRequest,
			MaxTokensPerDay:         req.MaxTokensPerDay,
			MaxTokensPerUserPerDay:  req.MaxTokensPerUserPerDay,
			InputCostPerMillionUSD:  req.InputCostPerMillionUSD,
			OutputCostPerMillionUSD: req.OutputCostPerMillionUSD,
			MaxCostUSDPerDay:        req.MaxCostUSDPerDay,
			MaxCostUSDPerUserPerDay: req.MaxCostUSDPerUserPerDay,
			AirGapped:               req.AirGapped,
			ProviderRegion:          providerRegion,
			TimeoutSeconds:          timeout,
		}
		if err := llmStore.UpsertTenantLLMConfig(r.Context(), tenant, c, actor); err != nil {
			writeError(w, err)
			return
		}
		a.invalidateTenantLLMService(tenant)
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "TENANT_LLM_CONFIG_UPDATE",
			Details: fmt.Sprintf("enabled=%t capability_mode=%s base_url=%s air_gapped=%t provider_region=%s max_cost_usd_per_day=%.4f max_cost_usd_per_user_per_day=%.4f input_cost_per_million_usd=%.4f output_cost_per_million_usd=%.4f api_key_configured=%t api_key_rotated=%t",
				c.Enabled, c.CapabilityMode, c.BaseURL, c.AirGapped, c.ProviderRegion, c.MaxCostUSDPerDay, c.MaxCostUSDPerUserPerDay, c.InputCostPerMillionUSD, c.OutputCostPerMillionUSD, c.APIKeyCiphertext != "", apiKeyRotated),
		})
		writeJSON(w, http.StatusOK, maskTenantLLMConfig(c, "tenant"))
	case http.MethodDelete:
		if !isAdminRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "removing tenant LLM configuration requires admin role"})
			return
		}
		if err := llmStore.DeleteTenantLLMConfig(r.Context(), tenant); err != nil {
			writeError(w, err)
			return
		}
		a.invalidateTenantLLMService(tenant)
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "TENANT_LLM_CONFIG_DELETE"})
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "tenant": tenant, "config_source": "env"})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// tenantLLMStatusSnapshot returns non-secret fields for /api/llm/status.
func (a *API) effectiveTenantLLMSummary(ctx context.Context, tenant string) (config.LLMConfig, string) {
	eff, source, _, err := a.effectiveLLMConfigForTenant(ctx, tenant)
	if err != nil {
		slog.Warn("resolve tenant LLM config", "tenant", tenant, "error", err)
	}
	return eff, source
}

func tenantLLMTimeout(seconds int) time.Duration {
	if seconds <= 0 {
		return 30 * time.Second
	}
	return time.Duration(seconds) * time.Second
}
