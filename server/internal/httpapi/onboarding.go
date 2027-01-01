package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/oidc"
	"github.com/janus-cbom/janus/server/internal/store"
)

// onboardingStep describes one operator setup checklist item. Actions are
// anchor targets (heading ids) inside Settings & Admin so the dashboard can
// deep-link without embedding configuration or secrets in the response.
type onboardingStep struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Status   string `json:"status"` // complete | attention | pending | optional
	Detail   string `json:"detail"`
	Action   string `json:"action,omitempty"`
	Optional bool   `json:"optional,omitempty"`
}

type onboardingResponse struct {
	TenantID  string           `json:"tenant_id"`
	Ready     bool             `json:"ready"`
	Completed int              `json:"completed"`
	Total     int              `json:"total"`
	Steps     []onboardingStep `json:"steps"`
}

func findSecurityCheck(resp securityHealthResponse, key string) *securityHealthCheck {
	for i := range resp.Checks {
		if resp.Checks[i].Key == key {
			return &resp.Checks[i]
		}
	}
	return nil
}

func buildOnboardingResponse(
	ctx context.Context,
	tenantID string,
	st store.Store,
	cfg config.Config,
) onboardingResponse {
	out := onboardingResponse{TenantID: tenantID, Steps: []onboardingStep{}}

	// 1. Database reachability.
	dbStep := onboardingStep{
		ID: "database", Title: "Database reachable", Action: "#admin-system-heading",
		Status: "complete", Detail: "PostgreSQL is reachable and migrations are applied.",
	}
	if err := st.Ping(ctx); err != nil {
		dbStep.Status = "attention"
		dbStep.Detail = "Database reachability check failed; confirm PostgreSQL and migration state."
	}
	out.Steps = append(out.Steps, dbStep)

	health := buildSecurityHealth(cfg)

	// 2. Secret hygiene (command signing, JWT, tenant secret KEK).
	secretStep := onboardingStep{
		ID: "secrets", Title: "Secret configuration", Action: "#admin-security-health-heading",
		Status: "complete",
		Detail: "Dedicated command-signing, JWT session and tenant encryption keys are configured.",
	}
	secretIssues := 0
	for _, key := range []string{"command_signing_key", "jwt_secret", "secret_encryption_key"} {
		check := findSecurityCheck(health, key)
		if check == nil || check.Status != "ok" {
			secretIssues++
		}
	}
	if secretIssues > 0 {
		secretStep.Status = "attention"
		secretStep.Detail = fmt.Sprintf("%d secret configuration check(s) need attention; review security health and the rotation guide.", secretIssues)
	}
	out.Steps = append(out.Steps, secretStep)

	// 3. Agent transport TLS / mTLS.
	tlsStep := onboardingStep{
		ID: "transport_tls", Title: "Agent transport TLS/mTLS", Action: "#admin-security-health-heading",
		Status: "attention",
		Detail: "Agent transport TLS is not fully enforced; configure certificates and require TLS/mTLS.",
	}
	if check := findSecurityCheck(health, "transport_tls"); check != nil {
		tlsStep.Detail = check.Detail
		if check.Status == "ok" {
			tlsStep.Status = "complete"
		}
	}
	out.Steps = append(out.Steps, tlsStep)

	// 4. Identity provider (optional; environment/local users still work).
	idStep := onboardingStep{
		ID: "identity", Title: "Single sign-on (optional)", Action: "#admin-oidc-heading",
		Status: "optional", Optional: true,
		Detail: "Using local users or environment credentials; configure OIDC SSO if required.",
	}
	oidcCfg, err := st.GetOIDCConfig(ctx, tenantID)
	if err == nil && oidcCfg != nil {
		idStep.Optional = false
	}
	switch {
	case err == nil && oidcCfg != nil && oidcCfg.Enabled:
		if verr := oidc.ValidateConfig(*oidcCfg); verr != nil {
			idStep.Status = "attention"
			idStep.Detail = "OIDC is enabled but configuration validation failed; review OIDC settings."
		} else {
			idStep.Status = "complete"
			idStep.Detail = "OIDC SSO is enabled and passes configuration validation."
		}
	case err == nil && oidcCfg != nil:
		idStep.Status = "pending"
		idStep.Detail = "OIDC configuration exists but is disabled for this tenant."
	case errors.Is(err, pgx.ErrNoRows):
		// Default optional state above.
	default:
		idStep.Status = "attention"
		idStep.Detail = "Could not load OIDC configuration."
	}
	out.Steps = append(out.Steps, idStep)

	// 5. First agent enrolled.
	agentStep := onboardingStep{
		ID: "agents", Title: "Agent enrolled", Action: "#admin-enrollment-heading",
		Status: "pending",
		Detail: "No managed agents registered yet; mint an enrollment token and install an agent.",
	}
	if ov, err := st.Overview(ctx, tenantID); err != nil {
		agentStep.Status = "attention"
		agentStep.Detail = "Could not load fleet overview for agent enrollment status."
	} else if ov != nil && ov.Assets > 0 {
		agentStep.Status = "complete"
		agentStep.Detail = fmt.Sprintf("%d managed agent(s) registered for this tenant.", ov.Assets)
	}
	out.Steps = append(out.Steps, agentStep)

	// 6. Audit chain integrity.
	auditStep := onboardingStep{
		ID: "audit", Title: "Audit chain verified", Action: "#admin-audit-heading",
		Status: "attention", Detail: "Audit chain could not be verified.",
	}
	if chain, err := st.VerifyAuditChain(ctx); err != nil {
		auditStep.Detail = "Audit chain verification failed; inspect server logs and audit storage."
	} else if chain != nil && chain.Valid {
		auditStep.Status = "complete"
		auditStep.Detail = fmt.Sprintf("Audit hash chain is valid (%d entries).", chain.EntriesChecked)
	} else if chain != nil {
		auditStep.Detail = fmt.Sprintf("Audit hash chain is invalid at entry %s.", chain.BrokenAtLogID)
	}
	out.Steps = append(out.Steps, auditStep)

	ready := true
	for _, step := range out.Steps {
		if step.Status == "complete" {
			out.Completed++
		}
		if !step.Optional && step.Status != "complete" {
			ready = false
		}
	}
	out.Total = len(out.Steps)
	out.Ready = ready
	return out
}

// adminOnboardingStatus handles GET /api/admin/onboarding-status for admins.
// It computes setup checklist status from existing configuration and store
// state without returning any secret material.
func (a *API) adminOnboardingStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	writeJSON(w, http.StatusOK, buildOnboardingResponse(r.Context(), tenant, a.store, a.cfg))
}
