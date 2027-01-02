package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/agentauth"
	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/totp"
)

type contextKey string

const (
	RoleContextKey              contextKey = "user_role"
	UserContextKey              contextKey = "user_name"
	TenantContextKey            contextKey = "tenant_id"
	ScopedPermissionsContextKey contextKey = "user_permissions"
	DepartmentScopeContextKey   contextKey = "user_department_scope"
)

// TenantFromContext returns the authenticated request's tenant (WP-020), or the default
// tenant when none is present (e.g. auth disabled or a pre-tenancy token).
func TenantFromContext(ctx context.Context) string {
	if t, ok := ctx.Value(TenantContextKey).(string); ok && t != "" {
		return t
	}
	return config.DefaultTenant
}

type JWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type JWTPayload struct {
	Sub             string   `json:"sub"`
	Role            string   `json:"role"`
	Tenant          string   `json:"tenant,omitempty"`
	PermissionGroup string   `json:"pgroup,omitempty"`
	Department      string   `json:"dept,omitempty"`
	Permissions     []string `json:"perms,omitempty"`
	Iat             int64    `json:"iat"`
	Exp             int64    `json:"exp"`
}

// jwtTTL returns the access-token lifetime. Configurable via JANUS_JWT_TTL (a Go
// duration like "8h" or "30m"); defaults to 24h and is clamped to [5m, 720h] so a
// typo can't mint effectively-immortal or instantly-expiring tokens (AUTH-001).
// Shorter tokens shrink the exposure window of a leaked token (relates to S3).
func jwtTTL() time.Duration {
	ttl := 24 * time.Hour
	if v := os.Getenv("JANUS_JWT_TTL"); v != "" {
		if parsed, err := time.ParseDuration(v); err == nil {
			ttl = parsed
		}
	}
	if ttl < 5*time.Minute {
		ttl = 5 * time.Minute
	}
	if ttl > 720*time.Hour {
		ttl = 720 * time.Hour
	}
	return ttl
}

func GenerateToken(username, role, tenant string, secret []byte) (string, error) {
	return GenerateTokenScoped(username, role, tenant, "", nil, secret)
}

// GenerateTokenScoped mints a JWT carrying a custom permission-group binding.
// An empty groupID produces a regular role-scoped token.
func GenerateTokenScoped(username, role, tenant, groupID string, permissions []string, secret []byte) (string, error) {
	return GenerateTokenScopedWithDepartment(username, role, tenant, groupID, "", permissions, secret)
}

// GenerateTokenScopedWithDepartment mints a scoped JWT that also carries an
// optional department scope restricting data access to a department subtree.
func GenerateTokenScopedWithDepartment(username, role, tenant, groupID, departmentID string, permissions []string, secret []byte) (string, error) {
	return generateTokenScopedUntil(username, role, tenant, groupID, departmentID, permissions, time.Time{}, secret)
}

// generateTokenScopedUntil mints a scoped/role token, capping exp at expiresAt
// when non-zero (used for short-lived break-glass admin sessions).
func generateTokenScopedUntil(username, role, tenant, groupID, departmentID string, permissions []string, expiresAt time.Time, secret []byte) (string, error) {
	header := JWTHeader{Alg: "HS256", Typ: "JWT"}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(headerBytes)

	if tenant == "" {
		tenant = config.DefaultTenant
	}
	now := time.Now()
	payload := JWTPayload{
		Sub:             username,
		Role:            role,
		Tenant:          tenant,
		PermissionGroup: groupID,
		Iat:             now.Unix(),
		Exp:             now.Add(jwtTTL()).Unix(),
	}
	if !expiresAt.IsZero() && expiresAt.Unix() < payload.Exp {
		payload.Exp = expiresAt.Unix()
	}
	if groupID != "" {
		payload.Permissions = append([]string{}, permissions...)
		if departmentID != "" {
			payload.Department = departmentID
		}
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)

	signingInput := headerB64 + "." + payloadB64
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	signatureBytes := mac.Sum(nil)
	signatureB64 := base64.RawURLEncoding.EncodeToString(signatureBytes)

	return signingInput + "." + signatureB64, nil
}

// VerifyToken validates the signature and expiry and returns (subject, role,
// issued-at unix, error). The issued-at is used by AuthMiddleware to honor
// password-change session invalidation (AUTH-002).
func VerifyToken(tokenStr string, secret []byte) (string, string, string, int64, error) {
	payload, err := VerifyTokenPayload(tokenStr, secret)
	if err != nil {
		return "", "", "", 0, err
	}
	tenant := payload.Tenant
	if tenant == "" {
		tenant = config.DefaultTenant // back-compat: tokens minted before tenancy
	}
	return payload.Sub, payload.Role, tenant, payload.Iat, nil
}

// VerifyTokenPayload validates the JWT signature/expiry and returns the full
// claim set including optional custom permission-group bindings.
func VerifyTokenPayload(tokenStr string, secret []byte) (*JWTPayload, error) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid token format")
	}

	headerB64, payloadB64, signatureB64 := parts[0], parts[1], parts[2]
	signingInput := headerB64 + "." + payloadB64

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	expectedSignature := mac.Sum(nil)
	expectedSignatureB64 := base64.RawURLEncoding.EncodeToString(expectedSignature)

	if !hmac.Equal([]byte(signatureB64), []byte(expectedSignatureB64)) {
		return nil, errors.New("invalid signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, err
	}

	var payload JWTPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, err
	}

	if time.Now().Unix() > payload.Exp {
		return nil, errors.New("token expired")
	}
	if payload.Tenant == "" {
		payload.Tenant = config.DefaultTenant
	}
	return &payload, nil
}

// AuthMiddleware verifies the bearer JWT. revokedBefore, if non-nil, returns the
// unix cutoff before which a user's tokens are invalid (a password change advances
// it) — a token with iat < cutoff is rejected so the change ends prior sessions
// (AUTH-002). Pass nil to disable the check.
// AuthMiddleware verifies dashboard JWTs with `secret` (the session/JWT key) and agent
// tokens with `agentSecret` (the command-signing key). Keeping them distinct (AUTH-03)
// means a leaked session secret cannot mint valid agent tokens, and vice-versa; they may
// be the same value when JANUS_JWT_SECRET is unset.
func AuthMiddleware(secret []byte, agentSecret []byte, disableAuth bool, revokedBefore func(context.Context, string) int64, agentVerify func(*http.Request) bool) func(http.Handler) http.Handler {
	return AuthMiddlewareWithTokens(secret, agentSecret, disableAuth, revokedBefore, agentVerify, nil)
}

// SharedTokenVerifier resolves an API token (jn_...) to an identity and, when
// the token is bound to a permission group, its scoped permissions.
type SharedTokenVerifier func(ctx context.Context, token string) (username, role, tenant, departmentID string, permissions []string, scoped bool, tokenID string, rateLimitPerMinute int, ok bool)

// AuthMiddlewareWithTokens is AuthMiddleware plus API service-account token
// verification. JWTs remain the primary browser session mechanism; tokens with
// the "jn_" prefix are looked up by hash and carry their own role/tenant scope.
func AuthMiddlewareWithTokens(secret []byte, agentSecret []byte, disableAuth bool, revokedBefore func(context.Context, string) int64, agentVerify func(*http.Request) bool, tokenVerify SharedTokenVerifier) func(http.Handler) http.Handler {
	tokenQuotas := newTokenQuotaLimiter()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if disableAuth {
				// Inject admin role by default if authentication is disabled
				ctx := context.WithValue(r.Context(), UserContextKey, "dev-admin")
				ctx = context.WithValue(ctx, RoleContextKey, "admin")
				ctx = context.WithValue(ctx, TenantContextKey, config.DefaultTenant)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			// The upgrade advisory is readable with a JWT (dashboard) or, when
			// ?host_uuid= is supplied, with host-bound agent auth (agents
			// checking for signed updates).
			upgradeAgentPath := r.URL.Path == "/api/agent/upgrade" && r.URL.Query().Get("host_uuid") != ""
			agentPath := r.URL.Path == "/api/agent/config" || r.URL.Path == "/api/agent/config-ack" ||
				r.URL.Path == "/api/agent/scan-command" || r.URL.Path == "/api/agent/command-ack" ||
				r.URL.Path == "/api/agent/heartbeat" ||
				strings.HasPrefix(r.URL.Path, "/api/agent/upgrade/artifact/") ||
				upgradeAgentPath ||
				(r.URL.Path == "/api/agent/diagnostics" && r.Method == http.MethodPost)
			if agentPath {
				hostUUID := r.URL.Query().Get("host_uuid")
				if hostUUID == "" {
					http.Error(w, "host_uuid is required", http.StatusBadRequest)
					return
				}
				if agentVerify != nil {
					// Per-agent mode (WP-029 P1): verify the per-agent HMAC request token.
					if !agentVerify(r) {
						metrics.ObserveAuthFailure("agent_auth")
						http.Error(w, "invalid agent authentication", http.StatusUnauthorized)
						return
					}
					next.ServeHTTP(w, r)
					return
				}
				// Shared mode (legacy): HMAC(command signing key, host_uuid).
				if !verifySharedAgentToken(agentSecret, hostUUID, r.Header.Get("X-Janus-Agent-Token")) {
					metrics.ObserveAuthFailure("agent_auth")
					http.Error(w, "invalid agent authentication", http.StatusUnauthorized)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			// /api/health, login, metrics and the ticket-authenticated WebSocket
			// endpoint are the only unauthenticated routes.
			if r.URL.Path == "/api/health" || r.URL.Path == "/api/livez" || r.URL.Path == "/api/readyz" || r.URL.Path == "/api/auth/login" || r.URL.Path == "/api/auth/ldap/login" || r.URL.Path == "/api/auth/oidc/login" || r.URL.Path == "/api/auth/oidc/callback" || r.URL.Path == "/api/auth/saml/login" || r.URL.Path == "/api/auth/saml/acs" || r.URL.Path == "/api/oauth2/token" || r.URL.Path == "/api/agent/enroll" || r.URL.Path == "/metrics" || r.URL.Path == "/api/ws" {
				next.ServeHTTP(w, r)
				return
			}

			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				metrics.ObserveAuthFailure("missing_header")
				http.Error(w, "missing authorization header", http.StatusUnauthorized)
				return
			}

			parts := strings.Split(authHeader, " ")
			if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
				metrics.ObserveAuthFailure("invalid_format")
				http.Error(w, "invalid authorization format", http.StatusUnauthorized)
				return
			}

			if tokenVerify != nil && strings.HasPrefix(parts[1], "jn_") {
				if tokenUser, tokenRole, tokenTenant, tokenDepartment, tokenPermissions, tokenScoped, tokenID, rateLimit, ok := tokenVerify(r.Context(), parts[1]); ok {
					if rateLimit > 0 {
						allowed, remaining, retryAfter, resetUnix := tokenQuotas.Allow(tokenID, rateLimit, time.Now())
						w.Header().Set("X-RateLimit-Limit", strconv.Itoa(rateLimit))
						w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
						w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(resetUnix, 10))
						if !allowed {
							w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusTooManyRequests)
							_ = json.NewEncoder(w).Encode(map[string]string{
								"error": "API token rate limit exceeded", "retry_after": strconv.Itoa(retryAfter),
							})
							return
						}
					}
					ctx := context.WithValue(r.Context(), UserContextKey, tokenUser)
					ctx = context.WithValue(ctx, RoleContextKey, tokenRole)
					ctx = context.WithValue(ctx, TenantContextKey, tokenTenant)
					if tokenScoped {
						ctx = WithScopedPermissions(ctx, tokenPermissions)
						if tokenDepartment != "" {
							ctx = WithDepartmentScope(ctx, tokenDepartment)
						}
					}
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				metrics.ObserveAuthFailure("invalid_token")
				http.Error(w, "unauthorized: invalid or expired API token", http.StatusUnauthorized)
				return
			}

			payload, err := VerifyTokenPayload(parts[1], secret)
			if err != nil {
				metrics.ObserveAuthFailure("invalid_token")
				http.Error(w, fmt.Sprintf("unauthorized: %v", err), http.StatusUnauthorized)
				return
			}
			username, role, tenant, iat := payload.Sub, payload.Role, payload.Tenant, payload.Iat

			if revokedBefore != nil {
				if cutoff := revokedBefore(r.Context(), username); cutoff > 0 && iat < cutoff {
					metrics.ObserveAuthFailure("revoked")
					http.Error(w, "unauthorized: session invalidated by a password change, please log in again", http.StatusUnauthorized)
					return
				}
			}

			ctx := context.WithValue(r.Context(), UserContextKey, username)
			ctx = context.WithValue(ctx, RoleContextKey, role)
			ctx = context.WithValue(ctx, TenantContextKey, tenant)
			if payload.PermissionGroup != "" {
				ctx = context.WithValue(ctx, ScopedPermissionsContextKey, permissionSet(payload.Permissions))
				if payload.Department != "" {
					ctx = WithDepartmentScope(ctx, payload.Department)
				}
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// verifySharedAgentToken validates the legacy shared-mode token HMAC(commandKey, host_uuid)
// in constant time.
func verifySharedAgentToken(agentSecret []byte, hostUUID, presented string) bool {
	if hostUUID == "" || presented == "" {
		return false
	}
	mac := hmac.New(sha256.New, agentSecret)
	_, _ = mac.Write([]byte(hostUUID))
	expected := fmt.Sprintf("%x", mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(presented))
}

// verifyAgentRequest authenticates a per-agent request (WP-029 P1): it checks the
// X-Janus-Agent-{Id,Ts,Auth} headers against the agent's stored credential (which must
// be active), using a key derived from the master with a replay window, and best-effort
// bumps last_auth_at. Used only when AgentAuthMode=per-agent.
func (a *API) verifyAgentRequest(r *http.Request) bool {
	agentID := r.Header.Get("X-Janus-Agent-Id")
	tsStr := r.Header.Get("X-Janus-Agent-Ts")
	token := r.Header.Get("X-Janus-Agent-Auth")
	if agentID == "" || tsStr == "" || token == "" {
		return false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false
	}
	cred, err := a.store.GetAgentCredential(r.Context(), agentID)
	if err != nil || cred == nil || cred.Status != "active" {
		return false
	}
	if cred.KeyMode != "derived" && cred.KeyMode != "" {
		// 'stored'-key mode is not enforced by this build's verifier yet.
		return false
	}
	// Bind the credential to the host_uuid it claims to act for. Agent requests carry
	// ?host_uuid= and enrollment records the binding on the credential.
	if hostUUID := r.URL.Query().Get("host_uuid"); hostUUID != "" {
		if cred.HostUUID == "" || cred.HostUUID != hostUUID {
			return false
		}
	}
	key, err := agentauth.DeriveKey(a.cfg.AgentKeyMaster, agentID)
	if err != nil {
		return false
	}
	if !agentauth.Verify(key, agentID, r.Method, r.URL.Path, ts, time.Now().Unix(), int64(a.cfg.AgentAuthWindowSeconds), token) {
		return false
	}
	_ = a.store.TouchAgentCredential(r.Context(), agentID)
	return true
}

// requireWriteRole gates the mutating branch of a read/write multiplexed handler to
// operator/admin (REM-1 / FEAT-ROLE-COVERAGE). It writes 403 and returns false when the
// caller lacks the role, so reads can stay open while writes are restricted. Returns true
// when auth is disabled (dev) since the middleware injects an admin context.
func requireWriteRole(w http.ResponseWriter, r *http.Request) bool {
	if canWriteRequest(r) {
		return true
	}
	metrics.ObserveAuthFailure("forbidden")
	http.Error(w, "forbidden: operator or admin role required", http.StatusForbidden)
	return false
}

func RequireRole(allowedRoles []string) func(http.Handler) http.Handler {
	adminOnly := len(allowedRoles) == 1 && allowedRoles[0] == "admin"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			roleVal := r.Context().Value(RoleContextKey)
			if roleVal == nil {
				http.Error(w, "forbidden: user context missing", http.StatusForbidden)
				return
			}
			userRole, _ := roleVal.(string)

			// Custom permission groups replace blanket role powers: a scoped
			// session must carry the explicit permission for this resource/action
			// and can never satisfy admin-only routes.
			if _, scoped := scopedPermissions(r.Context()); scoped {
				if !adminOnly && scopedRequestAllowed(r) {
					next.ServeHTTP(w, r)
					return
				}
				metrics.ObserveAuthFailure("forbidden")
				http.Error(w, "forbidden: insufficient permissions", http.StatusForbidden)
				return
			}

			matched := false
			for _, r := range allowedRoles {
				if r == userRole {
					matched = true
					break
				}
			}

			// hierarchy check: admin has access to everything
			if userRole == "admin" {
				matched = true
			}

			if !matched {
				metrics.ObserveAuthFailure("forbidden")
				http.Error(w, "forbidden: insufficient permissions", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code,omitempty"`
}

type LoginResponse struct {
	Token           string   `json:"token"`
	Role            string   `json:"role"`
	Scoped          bool     `json:"scoped,omitempty"`
	PermissionGroup string   `json:"permission_group,omitempty"`
	DepartmentID    string   `json:"department_id,omitempty"`
	Permissions     []string `json:"permissions,omitempty"`
}

func loginAudit(st store.Store, r *http.Request, username, tenant string, success bool, reason string) {
	if st == nil || username == "" {
		return
	}
	host := resolvedClientIP(r)
	action := "LOGIN_FAILED"
	if success {
		action = "LOGIN_SUCCESS"
	}
	insertAuditFor(r.Context(), st, &store.AuditLog{
		Username: username, TenantID: tenant, Action: action, Details: "ip=" + host + " reason=" + reason,
	})
}

// dummyBcryptHash is a valid bcrypt hash of a random value, compared against when
// no user matches so login timing doesn't leak username existence (S1).
var dummyBcryptHash = []byte("$2a$10$N9qo8uLOickgx2ZMRZoMy.Mrq4kZpaX3y0kF1cV1q1qFp9q1q1q1q")

// tenantLoginBlocked reports whether a tenant is archived/purged and therefore
// ineligible for new sessions. The default tenant always skips the lookup.
func tenantLoginBlocked(ctx context.Context, st store.Store, tenant string) bool {
	if st == nil || tenant == "" || tenant == config.DefaultTenant {
		return false
	}
	blocked, err := st.TenantBlocked(ctx, tenant)
	return err == nil && blocked
}

// LoginHandler authenticates against the env-configured credentials, preferring a
// persisted password override (from a prior /api/auth/change-password) when one
// exists for the matched user (AUTH-002). st may be nil (no override lookup).
func LoginHandler(secret []byte, disableAuth bool, creds []config.Credential, st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req LoginRequest
		// Body is optional when auth is disabled — ignore parse errors.
		_ = json.NewDecoder(r.Body).Decode(&req)

		var role, tenant string
		var permissionGroupID string
		var departmentID string
		var permissions []string
		var breakGlassReason string
		var breakGlassExpires time.Time
		tenant = config.DefaultTenant
		if disableAuth {
			// Auth disabled: any credentials (or none) get admin access.
			// The username defaults to "dev-admin" when not provided.
			if req.Username == "" {
				req.Username = "dev-admin"
			}
			role = "admin"
		} else {
			// Prefer an administrator-managed local user (supports lockout, MFA and
			// custom roles/tenants) and fall back to env-configured credentials.
			var local *store.LocalUser
			if st != nil {
				if lu, err := st.GetLocalUser(r.Context(), req.Username); err == nil {
					local = lu
				} else if !errors.Is(err, pgx.ErrNoRows) {
					// Store outage should not authenticate local users; fall through fail-safe.
					local = nil
				}
			}
			if local != nil {
				now := time.Now()
				localTenant := local.TenantID
				if localTenant == "" {
					localTenant = config.DefaultTenant
				}
				if tenantLoginBlocked(r.Context(), st, localTenant) {
					loginAudit(st, r, req.Username, localTenant, false, "tenant_archived")
					metrics.ObserveAuthFailure("login_failed")
					http.Error(w, "tenant is archived", http.StatusForbidden)
					return
				}
				if local.Status != "active" {
					loginAudit(st, r, req.Username, localTenant, false, "account_"+local.Status)
					metrics.ObserveAuthFailure("login_failed")
					http.Error(w, "invalid username or password", http.StatusUnauthorized)
					return
				}
				if bgLookup, ok := st.(interface {
					GetBreakGlassAccount(context.Context, string) (*store.BreakGlassAccount, error)
				}); ok {
					bg, bgErr := bgLookup.GetBreakGlassAccount(r.Context(), local.Username)
					if bgErr == nil && bg != nil {
						if bg.RevokedAt != nil || !bg.ExpiresAt.After(now) {
							loginAudit(st, r, req.Username, localTenant, false, "break_glass_expired")
							metrics.ObserveAuthFailure("login_failed")
							http.Error(w, "break-glass account expired or revoked", http.StatusUnauthorized)
							return
						}
						breakGlassReason = "break_glass"
						breakGlassExpires = bg.ExpiresAt
					} else if bgErr != nil && !errors.Is(bgErr, pgx.ErrNoRows) {
						writeError(w, bgErr)
						return
					}
				}
				if local.LockedUntil != nil && local.LockedUntil.After(now) {
					wait := int(time.Until(*local.LockedUntil).Seconds())
					if wait < 1 {
						wait = 1
					}
					w.Header().Set("Retry-After", strconv.Itoa(wait))
					loginAudit(st, r, req.Username, localTenant, false, "locked")
					metrics.ObserveAuthFailure("login_failed")
					http.Error(w, "account temporarily locked due to failed login attempts", http.StatusTooManyRequests)
					return
				}
				if err := bcrypt.CompareHashAndPassword([]byte(local.PasswordHash), []byte(req.Password)); err != nil {
					lockedUntil, _ := st.RecordLoginFailure(r.Context(), local.Username, 5, 15*time.Minute)
					reason := "bad_password"
					if !lockedUntil.IsZero() {
						reason = "bad_password_locked"
						if wait := int(time.Until(lockedUntil).Seconds()); wait > 0 {
							w.Header().Set("Retry-After", strconv.Itoa(wait))
						}
					}
					loginAudit(st, r, req.Username, localTenant, false, reason)
					metrics.ObserveAuthFailure("login_failed")
					http.Error(w, "invalid username or password", http.StatusUnauthorized)
					return
				}
				if local.MFAEnabled {
					if !totp.Verify(local.MFASecret, req.TOTPCode, now, 1) {
						_, _ = st.RecordLoginFailure(r.Context(), local.Username, 5, 15*time.Minute)
						loginAudit(st, r, req.Username, localTenant, false, "invalid_totp")
						metrics.ObserveAuthFailure("login_failed")
						http.Error(w, "invalid or missing multi-factor authentication code", http.StatusUnauthorized)
						return
					}
				}
				_ = st.RecordLoginSuccess(r.Context(), local.Username)
				auditReason := "local_user"
				if breakGlassReason != "" {
					auditReason = breakGlassReason
				}
				loginAudit(st, r, req.Username, localTenant, true, auditReason)
				role = local.Role
				tenant = local.TenantID
				if tenant == "" {
					tenant = config.DefaultTenant
				}
				if local.PermissionGroupID != nil && *local.PermissionGroupID != "" {
					if group, gErr := st.GetPermissionGroup(r.Context(), tenant, *local.PermissionGroupID); gErr == nil && group != nil {
						permissionGroupID = group.GroupID
						departmentID = group.DepartmentID
						permissions = group.Permissions
					}
				}
			} else {
				// Credentials come from config (env), bcrypt-hashed - no compiled-in
				// passwords (S1). Always run one bcrypt compare (against a dummy hash on
				// miss) to avoid leaking which usernames exist.
				var matched *config.Credential
				for i := range creds {
					if subtle.ConstantTimeCompare([]byte(creds[i].Username), []byte(req.Username)) == 1 {
						matched = &creds[i]
						break
					}
				}
				envTenant := ""
				hash := dummyBcryptHash
				if matched != nil {
					envTenant = matched.TenantID
					hash = matched.Hash
					// A runtime password change persists a new hash that supersedes the
					// env-configured one (AUTH-002).
					if st != nil {
						if oh, _, ok, err := st.GetCredentialOverride(r.Context(), matched.Username); err == nil && ok {
							hash = oh
						}
					}
				}
				if err := bcrypt.CompareHashAndPassword(hash, []byte(req.Password)); err != nil || matched == nil {
					loginAudit(st, r, req.Username, envTenant, false, "bad_password")
					metrics.ObserveAuthFailure("login_failed")
					http.Error(w, "invalid username or password", http.StatusUnauthorized)
					return
				}
				loginTenant := envTenant
				if loginTenant == "" {
					loginTenant = config.DefaultTenant
				}
				if tenantLoginBlocked(r.Context(), st, loginTenant) {
					loginAudit(st, r, req.Username, envTenant, false, "tenant_archived")
					metrics.ObserveAuthFailure("login_failed")
					http.Error(w, "tenant is archived", http.StatusForbidden)
					return
				}
				loginAudit(st, r, req.Username, envTenant, true, "env_user")
				role = matched.Role
				if matched.TenantID != "" {
					tenant = matched.TenantID
				}
			}
		}

		token, err := generateTokenScopedUntil(req.Username, role, tenant, permissionGroupID, departmentID, permissions, breakGlassExpires, secret)
		if err != nil {
			writeError(w, err)
			return
		}

		resp := LoginResponse{Token: token, Role: role}
		if permissionGroupID != "" {
			resp.Scoped = true
			resp.PermissionGroup = permissionGroupID
			resp.DepartmentID = departmentID
			resp.Permissions = permissions
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}
}
