package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/samlsp"
	"github.com/janus-cbom/janus/server/internal/store"
)

const samlStateTTL = 10 * time.Minute

// adminSAMLConfig handles GET/PUT/DELETE /api/admin/saml-config.
func (a *API) adminSAMLConfig(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		cfg, err := a.store.GetSAMLConfig(r.Context(), tenant)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "SAML is not configured for this tenant"})
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	case http.MethodPut, http.MethodPost:
		cfg := samlsp.DefaultConfig()
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		cfg.TenantID = tenant
		cfg.UpdatedBy = ""
		cfg = samlsp.NormalizeConfig(cfg)
		if err := samlsp.ValidateConfig(cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := a.store.UpdateSAMLConfig(r.Context(), tenant, &cfg, actor); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "SAML_CONFIG_UPDATE",
			Details: fmt.Sprintf("enabled=%t idp_entity_id=%s sp_entity_id=%s acs_url=%s",
				cfg.Enabled, cfg.IDPEntityID, cfg.SPEntityID, cfg.ACSURL),
		})
		writeJSON(w, http.StatusOK, cfg)
	case http.MethodDelete:
		if err := a.store.DeleteSAMLConfig(r.Context(), tenant); err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "SAML_CONFIG_DELETE", Details: "tenant=" + tenant})
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "tenant": tenant})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// samlLogin handles GET /api/auth/saml/login?tenant=…: creates a single-use
// request state and redirects to the configured IdP SSO URL (Redirect binding).
func (a *API) samlLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := strings.TrimSpace(r.URL.Query().Get("tenant"))
	if tenant == "" {
		tenant = config.DefaultTenant
	}
	cfg, err := a.store.GetSAMLConfig(r.Context(), tenant)
	if err != nil || cfg == nil || !cfg.Enabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "SAML is not enabled for this tenant"})
		return
	}
	if err := samlsp.ValidateConfig(*cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	state, err := samlsp.RandomToken(32)
	if err != nil {
		writeError(w, err)
		return
	}
	requestID, err := samlsp.NewRequestID()
	if err != nil {
		writeError(w, err)
		return
	}
	sum := sha256.Sum256([]byte(state))
	now := time.Now().UTC()
	if err := a.store.CreateSAMLAuthState(r.Context(), &store.SAMLAuthState{
		StateHash: hex.EncodeToString(sum[:]), TenantID: tenant,
		RequestID: requestID, ExpiresAt: now.Add(samlStateTTL),
	}); err != nil {
		writeError(w, err)
		return
	}
	redirectURL, err := samlsp.AuthnRequestURL(*cfg, requestID, state, now)
	if err != nil {
		writeError(w, err)
		return
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// samlACS handles POST /api/auth/saml/acs: consumes the relay/request state,
// validates the signed assertion, JIT-provisions the user and issues a JWT.
func (a *API) samlACS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid SAML form submission"})
		return
	}
	response := strings.TrimSpace(r.FormValue("SAMLResponse"))
	relayState := strings.TrimSpace(r.FormValue("RelayState"))
	if response == "" || relayState == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SAMLResponse and RelayState are required"})
		return
	}
	sum := sha256.Sum256([]byte(relayState))
	state, err := a.store.ConsumeSAMLAuthState(r.Context(), hex.EncodeToString(sum[:]), time.Now().UTC())
	if err != nil || state == nil {
		metrics.ObserveAuthFailure("saml_state")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or expired SAML state"})
		return
	}
	tenant := state.TenantID
	cfg, err := a.store.GetSAMLConfig(r.Context(), tenant)
	if err != nil || cfg == nil || !cfg.Enabled {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SAML is not enabled for this tenant"})
		return
	}
	if err := samlsp.ValidateConfig(*cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	claims, err := samlsp.ValidateResponse(*cfg, response, state.RequestID, time.Now().UTC())
	if err != nil {
		loginAudit(a.store, r, "saml", tenant, false, "saml_invalid_response")
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "SAML assertion validation failed"})
		return
	}
	if !samlsp.DomainAllowed(*cfg, claims.Email) {
		loginAudit(a.store, r, claims.Subject, tenant, false, "saml_domain_not_allowed")
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "email domain is not allowed for this tenant"})
		return
	}
	if tenantLoginBlocked(r.Context(), a.store, tenant) {
		loginAudit(a.store, r, claims.Subject, tenant, false, "saml_tenant_archived")
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant is archived"})
		return
	}
	role := samlsp.RoleForClaims(*cfg, claims)
	user, err := a.store.ProvisionSAMLUser(r.Context(), tenant, cfg.IDPEntityID, claims.Subject, claims.Email, claims.DisplayName, role)
	if err != nil {
		slog.Error("SAML JIT provisioning failed", "tenant", tenant, "error", err)
		writeError(w, err)
		return
	}
	if user.Status != "active" {
		loginAudit(a.store, r, user.Username, tenant, false, "saml_account_"+user.Status)
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "account is not active"})
		return
	}
	token, err := GenerateToken(user.Username, user.Role, tenant, a.jwtSecret)
	if err != nil {
		writeError(w, err)
		return
	}
	loginAudit(a.store, r, user.Username, tenant, true, "saml")
	writeJSON(w, http.StatusOK, map[string]string{
		"token": token, "role": user.Role, "username": user.Username, "tenant_id": tenant,
	})
}
