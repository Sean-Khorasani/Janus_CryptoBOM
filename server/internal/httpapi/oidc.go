package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/oidc"
	"github.com/janus-cbom/janus/server/internal/store"
)

const oidcStateTTL = 10 * time.Minute

func maskOIDCConfig(cfg *oidc.Config) *oidc.Config {
	if cfg == nil {
		return nil
	}
	c := *cfg
	if c.ClientSecret != "" {
		c.ClientSecret = maskedSecret
	}
	return &c
}

// adminOIDCConfig handles GET/PUT/DELETE /api/admin/oidc-config for the caller's tenant.
func (a *API) adminOIDCConfig(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		cfg, err := a.store.GetOIDCConfig(r.Context(), tenant)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "OIDC is not configured for this tenant"})
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, maskOIDCConfig(cfg))
	case http.MethodPut, http.MethodPost:
		cfg := oidc.DefaultConfig()
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		cfg.TenantID = tenant
		cfg.UpdatedBy = ""
		if len(cfg.Scopes) == 0 {
			cfg.Scopes = []string{"openid", "profile", "email"}
		}
		if cfg.GroupClaim == "" {
			cfg.GroupClaim = "groups"
		}
		if cfg.DefaultRole == "" {
			cfg.DefaultRole = "viewer"
		}
		// Preserve the stored secret when the dashboard echoes the masked value
		// (or leaves it empty on update).
		if cfg.ClientSecret == "" || cfg.ClientSecret == maskedSecret {
			if existing, err := a.store.GetOIDCConfig(r.Context(), tenant); err == nil && existing != nil {
				cfg.ClientSecret = existing.ClientSecret
			} else if cfg.ClientSecret == maskedSecret {
				cfg.ClientSecret = ""
			}
		}
		if err := oidc.ValidateConfig(cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := a.store.UpdateOIDCConfig(r.Context(), tenant, &cfg, actor); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "OIDC_CONFIG_UPDATE",
			Details:  "issuer=" + cfg.IssuerURL + " client_id=" + cfg.ClientID + " default_role=" + cfg.DefaultRole + " enabled=" + map[bool]string{true: "true", false: "false"}[cfg.Enabled],
		})
		writeJSON(w, http.StatusOK, maskOIDCConfig(&cfg))
	case http.MethodDelete:
		if err := a.store.DeleteOIDCConfig(r.Context(), tenant); err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "OIDC_CONFIG_DELETE"})
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "tenant": tenant})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// oidcLogin starts the authorization-code + PKCE flow for the requested tenant.
func (a *API) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := strings.TrimSpace(r.URL.Query().Get("tenant"))
	if tenant == "" {
		tenant = config.DefaultTenant
	}
	cfg, err := a.store.GetOIDCConfig(r.Context(), tenant)
	if err != nil || cfg == nil || !cfg.Enabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "OIDC is not enabled for this tenant"})
		return
	}
	if err := oidc.ValidateConfig(*cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	client := netguard.NewSafeClient(10 * time.Second)
	discovery, err := oidc.FetchDiscovery(r.Context(), client, cfg.IssuerURL)
	if err != nil {
		slog.Warn("OIDC discovery failed", "tenant", tenant, "error", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "OIDC provider discovery failed"})
		return
	}
	state, err := oidc.RandomToken(32)
	if err != nil {
		writeError(w, err)
		return
	}
	nonce, err := oidc.RandomToken(16)
	if err != nil {
		writeError(w, err)
		return
	}
	verifier, err := oidc.RandomToken(32)
	if err != nil {
		writeError(w, err)
		return
	}
	sum := sha256.Sum256([]byte(state))
	if err := a.store.CreateOIDCAuthState(r.Context(), &store.OIDCAuthState{
		StateHash:    hex.EncodeToString(sum[:]),
		TenantID:     tenant,
		CodeVerifier: verifier,
		Nonce:        nonce,
		RedirectURI:  cfg.RedirectURL,
		ExpiresAt:    time.Now().Add(oidcStateTTL),
	}); err != nil {
		writeError(w, err)
		return
	}
	authURL, err := oidc.AuthCodeURL(discovery, *cfg, state, nonce, verifier)
	if err != nil {
		writeError(w, err)
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

// oidcCallback validates state, exchanges the code, verifies the ID token,
// JIT-provisions the local user and issues a Janus session JWT.
func (a *API) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	if idpErr := q.Get("error"); idpErr != "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "OIDC authentication was not completed"})
		return
	}
	state := q.Get("state")
	code := q.Get("code")
	if state == "" || code == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "state and code are required"})
		return
	}
	sum := sha256.Sum256([]byte(state))
	stateRec, err := a.store.ConsumeOIDCAuthState(r.Context(), hex.EncodeToString(sum[:]), time.Now())
	if err != nil || stateRec == nil {
		metrics.ObserveAuthFailure("oidc_state")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or expired OIDC state"})
		return
	}
	tenant := stateRec.TenantID
	cfg, err := a.store.GetOIDCConfig(r.Context(), tenant)
	if err != nil || cfg == nil || !cfg.Enabled {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "OIDC is not enabled for this tenant"})
		return
	}
	client := netguard.NewSafeClient(10 * time.Second)
	discovery, err := oidc.FetchDiscovery(r.Context(), client, cfg.IssuerURL)
	if err != nil {
		slog.Warn("OIDC discovery failed during callback", "tenant", tenant, "error", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "OIDC provider discovery failed"})
		return
	}
	exchangeCfg := *cfg
	if stateRec.RedirectURI != "" {
		exchangeCfg.RedirectURL = stateRec.RedirectURI
	}
	idToken, err := oidc.ExchangeCode(r.Context(), client, discovery, exchangeCfg, code, stateRec.CodeVerifier)
	if err != nil {
		loginAudit(a.store, r, "oidc", tenant, false, "oidc_exchange_failed")
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "OIDC token exchange failed"})
		return
	}
	keys, err := oidc.FetchJWKS(r.Context(), client, discovery.JWKSUri)
	if err != nil {
		slog.Warn("OIDC JWKS fetch failed", "tenant", tenant, "error", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "OIDC signing keys unavailable"})
		return
	}
	claims, err := oidc.VerifyIDToken(idToken, keys, discovery.Issuer, cfg.ClientID, stateRec.Nonce, time.Now())
	if err != nil {
		// Bind redirect URI consistency: the token was exchanged with the stored URI.
		loginAudit(a.store, r, "oidc", tenant, false, "oidc_invalid_token")
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "OIDC identity token verification failed"})
		return
	}
	if !oidc.DomainAllowed(*cfg, claims.Email) {
		loginAudit(a.store, r, claims.Subject, tenant, false, "oidc_domain_not_allowed")
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "email domain is not allowed for this tenant"})
		return
	}
	if tenantLoginBlocked(r.Context(), a.store, tenant) {
		loginAudit(a.store, r, claims.Subject, tenant, false, "oidc_tenant_archived")
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant is archived"})
		return
	}
	role := oidc.RoleForClaims(*cfg, claims)
	displayName := claims.Name
	if displayName == "" {
		displayName = claims.PreferredUsername
	}
	user, err := a.store.ProvisionOIDCUser(r.Context(), tenant, discovery.Issuer, claims.Subject, claims.Email, displayName, role)
	if err != nil {
		slog.Error("OIDC JIT provisioning failed", "tenant", tenant, "error", err)
		writeError(w, err)
		return
	}
	if user.Status != "active" {
		loginAudit(a.store, r, user.Username, tenant, false, "oidc_account_"+user.Status)
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "account is not active"})
		return
	}
	token, err := GenerateToken(user.Username, user.Role, tenant, a.jwtSecret)
	if err != nil {
		writeError(w, err)
		return
	}
	loginAudit(a.store, r, user.Username, tenant, true, "oidc")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"token":     token,
		"role":      user.Role,
		"username":  user.Username,
		"tenant_id": tenant,
	})
}
