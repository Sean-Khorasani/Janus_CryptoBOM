package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/totp"
)

const stepUpHeader = "X-Janus-Step-Up"

// StepUpClaims are the signed claims of a short-lived MFA step-up token. The
// token is bound to one local username and tenant and is independent from
// session JWTs (separate prefix and derived signing key).
type StepUpClaims struct {
	Sub     string `json:"sub"`
	Tenant  string `json:"tenant"`
	Purpose string `json:"purpose"`
	Iat     int64  `json:"iat"`
	Exp     int64  `json:"exp"`
}

func stepUpTTL() time.Duration {
	ttl := 5 * time.Minute
	if v := os.Getenv("JANUS_STEP_UP_TTL"); v != "" {
		if parsed, err := time.ParseDuration(v); err == nil {
			ttl = parsed
		}
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	return ttl
}

func deriveStepUpKey(secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("janus-step-up-key-v1"))
	return mac.Sum(nil)
}

// GenerateStepUpToken mints a short-lived MFA step-up token for username in tenant.
func GenerateStepUpToken(username, tenant string, ttl time.Duration, secret []byte) (string, time.Time, error) {
	if username == "" || tenant == "" {
		return "", time.Time{}, errors.New("username and tenant are required")
	}
	if len(secret) == 0 {
		return "", time.Time{}, errors.New("step-up signing secret unavailable")
	}
	if ttl <= 0 {
		ttl = stepUpTTL()
	}
	now := time.Now().UTC()
	expiresAt := now.Add(ttl)
	claims := StepUpClaims{
		Sub: username, Tenant: tenant, Purpose: "janus.step_up",
		Iat: now.Unix(), Exp: expiresAt.Unix(),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, deriveStepUpKey(secret))
	mac.Write([]byte(payloadB64))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return "su_" + payloadB64 + "." + signature, expiresAt, nil
}

// VerifyStepUpToken validates a step-up token's signature, purpose, expiry and
// required bindings.
func VerifyStepUpToken(token string, secret []byte) (*StepUpClaims, error) {
	if !strings.HasPrefix(token, "su_") || len(secret) == 0 {
		return nil, errors.New("invalid step-up token")
	}
	parts := strings.Split(strings.TrimPrefix(token, "su_"), ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("invalid step-up token")
	}
	provided, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid step-up token")
	}
	mac := hmac.New(sha256.New, deriveStepUpKey(secret))
	mac.Write([]byte(parts[0]))
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return nil, errors.New("invalid step-up token signature")
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid step-up token")
	}
	var claims StepUpClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errors.New("invalid step-up token claims")
	}
	if claims.Purpose != "janus.step_up" || claims.Sub == "" || claims.Tenant == "" {
		return nil, errors.New("invalid step-up token claims")
	}
	if time.Now().Unix() >= claims.Exp {
		return nil, errors.New("step-up token expired")
	}
	return &claims, nil
}

func writeStepUpRequired(w http.ResponseWriter) {
	metrics.ObserveAuthFailure("step_up_required")
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "step-up authentication required",
		"code":  "step_up_required",
	})
}

// requireStepUpRequest checks the X-Janus-Step-Up header against the current
// request actor and tenant. It writes a 403 step_up_required response on failure.
func requireStepUpRequest(w http.ResponseWriter, r *http.Request, secret []byte, disableAuth bool) bool {
	if disableAuth {
		return true
	}
	claims, err := VerifyStepUpToken(strings.TrimSpace(r.Header.Get(stepUpHeader)), secret)
	if err != nil {
		writeStepUpRequired(w)
		return false
	}
	username, _ := r.Context().Value(UserContextKey).(string)
	if claims.Sub == "" || claims.Sub != username || claims.Tenant != TenantFromContext(r.Context()) {
		writeStepUpRequired(w)
		return false
	}
	return true
}

// RequireStepUpFor enforces a valid step-up token for the listed HTTP methods
// (all methods when none are given).
func RequireStepUpFor(secret []byte, disableAuth bool, methods ...string) func(http.Handler) http.Handler {
	allow := map[string]bool{}
	for _, method := range methods {
		allow[strings.ToUpper(strings.TrimSpace(method))] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(allow) > 0 && !allow[r.Method] {
				next.ServeHTTP(w, r)
				return
			}
			if !requireStepUpRequest(w, r, secret, disableAuth) {
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// authStepUp issues a short-lived MFA step-up token for the signed-in local user
// after verifying the account password and a current TOTP code.
func (a *API) authStepUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	username, _ := r.Context().Value(UserContextKey).(string)
	if username == "" || strings.HasPrefix(username, "api-token:") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "step-up authentication requires a signed-in local user session"})
		return
	}
	if a.disableAuth {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "step-up authentication is not used when authentication is disabled"})
		return
	}
	local, err := a.store.GetLocalUser(r.Context(), username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "step-up authentication requires a local user account"})
			return
		}
		writeError(w, err)
		return
	}
	if local.Status != "active" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account is not active"})
		return
	}
	if local.LockedUntil != nil && local.LockedUntil.After(time.Now()) {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "account temporarily locked due to failed login attempts"})
		return
	}
	if !local.MFAEnabled {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "multi-factor authentication must be enabled before step-up authentication can be used",
			"code":  "mfa_required",
		})
		return
	}
	var req mfaRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	tenant := TenantFromContext(r.Context())
	now := time.Now()
	if bcrypt.CompareHashAndPassword([]byte(local.PasswordHash), []byte(req.Password)) != nil {
		_, _ = a.store.RecordLoginFailure(r.Context(), local.Username, 5, 15*time.Minute)
		a.insertAudit(r, &store.AuditLog{
			Username: local.Username, Action: "STEP_UP_FAILED",
			Details: "reason=bad_password tenant=" + tenant,
		})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid password or authentication code"})
		return
	}
	if !totp.Verify(local.MFASecret, req.Code, now, 1) {
		_, _ = a.store.RecordLoginFailure(r.Context(), local.Username, 5, 15*time.Minute)
		a.insertAudit(r, &store.AuditLog{
			Username: local.Username, Action: "STEP_UP_FAILED",
			Details: "reason=bad_code tenant=" + tenant,
		})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid password or authentication code"})
		return
	}
	token, expiresAt, err := GenerateStepUpToken(username, tenant, stepUpTTL(), a.jwtSecret)
	if err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: username, Action: "STEP_UP_GRANTED",
		Details: fmt.Sprintf("method=totp tenant=%s expires_at=%s", tenant, expiresAt.UTC().Format(time.RFC3339)),
	})
	ttlSeconds := int(time.Until(expiresAt).Seconds())
	if ttlSeconds < 1 {
		ttlSeconds = 1
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"step_up_token": token,
		"expires_at":    expiresAt,
		"ttl_seconds":   ttlSeconds,
	})
}
