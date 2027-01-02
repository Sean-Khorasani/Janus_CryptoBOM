package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/totp"
)

var validIAMRoles = map[string]bool{"viewer": true, "operator": true, "admin": true}

// verifyAPIToken resolves a jn_... bearer token by hash for AuthMiddlewareWithTokens.
// Tokens bound to a permission group carry that group's live permission set so
// group permission changes apply to existing API tokens immediately.
func (a *API) verifyAPIToken(ctx context.Context, raw string) (string, string, string, string, []string, bool, string, int, bool) {
	if len(raw) < 20 || !strings.HasPrefix(raw, "jn_") {
		return "", "", "", "", nil, false, "", 0, false
	}
	sum := sha256.Sum256([]byte(raw))
	tok, err := a.store.GetAPITokenByHash(ctx, hex.EncodeToString(sum[:]))
	if err != nil || tok == nil || tok.RevokedAt != nil {
		return "", "", "", "", nil, false, "", 0, false
	}
	now := time.Now()
	if tok.ExpiresAt != nil && !tok.ExpiresAt.After(now) {
		return "", "", "", "", nil, false, "", 0, false
	}
	if !validIAMRoles[tok.Role] {
		return "", "", "", "", nil, false, "", 0, false
	}
	tenant := tok.TenantID
	if tenant == "" {
		tenant = config.DefaultTenant
	}
	actor := "api-token:" + tok.Name
	if tok.Name == "" {
		actor = "api-token:" + tok.TokenID
	}
	var permissions []string
	departmentID := ""
	scoped := false
	if tok.PermissionGroupID != nil && *tok.PermissionGroupID != "" {
		if tok.Role == "admin" {
			return "", "", "", "", nil, false, "", 0, false
		}
		group, gErr := a.store.GetPermissionGroup(ctx, tenant, *tok.PermissionGroupID)
		if gErr != nil || group == nil || group.TenantID != tenant {
			return "", "", "", "", nil, false, "", 0, false
		}
		permissions = group.Permissions
		departmentID = group.DepartmentID
		scoped = true
	}
	go func(tokenID string) {
		if a.store == nil {
			return
		}
		tctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = a.store.TouchAPIToken(tctx, tokenID)
	}(tok.TokenID)
	return actor, tok.Role, tenant, departmentID, permissions, scoped, tok.TokenID, tok.RateLimitPerMinute, true
}

// adminUsers handles GET (list local users for caller tenant) and POST
// (create/update a local user) at /api/admin/users.
func (a *API) adminUsers(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	username, _ := r.Context().Value(UserContextKey).(string)
	switch r.Method {
	case http.MethodGet:
		users, err := a.store.ListLocalUsers(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, users)
	case http.MethodPost:
		var req struct {
			Username          string  `json:"username"`
			Password          string  `json:"password"`
			Role              string  `json:"role"`
			Status            string  `json:"status"`
			PermissionGroupID *string `json:"permission_group_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		req.Role = strings.ToLower(strings.TrimSpace(req.Role))
		req.Status = strings.ToLower(strings.TrimSpace(req.Status))
		if req.Username == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required"})
			return
		}
		if !validIAMRoles[req.Role] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be viewer, operator or admin"})
			return
		}
		if req.Status == "" {
			req.Status = "active"
		}
		if req.Status != "active" && req.Status != "disabled" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be active or disabled"})
			return
		}
		existing, err := a.store.GetLocalUser(r.Context(), req.Username)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		if existing == nil {
			if settings, sErr := a.store.GetTenantSettings(r.Context(), tenant); sErr == nil && settings != nil && settings.MaxLocalUsers > 0 {
				if count, cErr := a.store.CountLocalUsersForTenant(r.Context(), tenant); cErr == nil && count >= settings.MaxLocalUsers {
					writeJSON(w, http.StatusConflict, map[string]string{"error": "tenant local-user quota reached"})
					return
				}
			}
		}
		if existing != nil && existing.TenantID != tenant {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		var permissionGroupID *string
		if req.PermissionGroupID != nil {
			if raw := strings.TrimSpace(*req.PermissionGroupID); raw != "" {
				group, gErr := a.store.GetPermissionGroup(r.Context(), tenant, raw)
				if gErr != nil {
					if errors.Is(gErr, pgx.ErrNoRows) {
						writeJSON(w, http.StatusBadRequest, map[string]string{"error": "permission_group_id not found in tenant"})
						return
					}
					writeError(w, gErr)
					return
				}
				id := group.GroupID
				permissionGroupID = &id
			}
		} else if existing != nil {
			permissionGroupID = existing.PermissionGroupID
		}
		if req.Role == "admin" && permissionGroupID != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "permission groups cannot be assigned to admin users"})
			return
		}
		previousGroup := ""
		if existing != nil && existing.PermissionGroupID != nil {
			previousGroup = *existing.PermissionGroupID
		}
		newGroup := ""
		if permissionGroupID != nil {
			newGroup = *permissionGroupID
		}
		user := &store.LocalUser{Username: req.Username, Role: req.Role, Status: req.Status, TenantID: tenant, PermissionGroupID: permissionGroupID}
		action := "IAM_USER_CREATE"
		if existing != nil {
			if existing.Role == "admin" && existing.Status == "active" && (req.Role != "admin" || req.Status != "active") {
				if users, err := a.store.ListLocalUsers(r.Context(), tenant); err == nil {
					admins := 0
					for _, u := range users {
						if u.Role == "admin" && u.Status == "active" && u.Username != existing.Username {
							admins++
						}
					}
					if admins == 0 {
						writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot deactivate or demote the last active admin for this tenant"})
						return
					}
				}
			}
			action = "IAM_USER_UPDATE"
			user.UserID = existing.UserID
			user.PasswordHash = existing.PasswordHash
		}
		if req.Password != "" {
			if len(req.Password) < minPasswordLength {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password must be at least 12 characters"})
				return
			}
			hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
			if err != nil {
				writeError(w, err)
				return
			}
			user.PasswordHash = string(hash)
		}
		if user.PasswordHash == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password is required for a new user"})
			return
		}
		if err := a.store.UpsertLocalUser(r.Context(), user); err != nil {
			writeError(w, err)
			return
		}
		if req.Password != "" {
			// An administrator password reset ends the target user's existing sessions;
			// mirror the hash into credential_overrides so replicas observe the cutoff.
			updated, err := a.store.SetCredentialOverride(r.Context(), user.Username, []byte(user.PasswordHash))
			if err != nil {
				updated = user.UpdatedAt
			}
			if updated.IsZero() {
				updated = time.Now()
			}
			if a.revoked != nil {
				a.revoked.set(user.Username, revocationCutoff(updated))
			}
		} else if existing != nil && previousGroup != newGroup {
			// A permission-group change ends the target's existing sessions so
			// stale JWT permission claims cannot outlive the assignment.
			_ = a.revokeUserSessions(r.Context(), user)
		}
		groupDetail := "none"
		if newGroup != "" {
			groupDetail = newGroup
		}
		a.insertAudit(r, &store.AuditLog{
			Username: username, Action: action,
			Details: "user=" + user.Username + " role=" + user.Role + " tenant=" + tenant + " status=" + user.Status + " permission_group=" + groupDetail,
		})
		writeJSON(w, http.StatusOK, user)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// adminUserByUsername handles DELETE /api/admin/users/{username} and
// POST /api/admin/users/{username}/revoke-sessions.
func (a *API) adminUserByUsername(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	rest := strings.TrimPrefix(r.URL.Path, "/api/admin/users/")
	if strings.HasSuffix(rest, "/revoke-sessions") {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		target := strings.TrimSuffix(rest, "/revoke-sessions")
		if target == "" || strings.Contains(target, "/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		user, err := a.store.GetLocalUser(r.Context(), target)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
				return
			}
			writeError(w, err)
			return
		}
		if user.TenantID != tenant {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		// Mirror the user's current hash into credential_overrides so the new
		// updated_at becomes the shared session-revocation cutoff across replicas.
		updated, err := a.store.SetCredentialOverride(r.Context(), user.Username, []byte(user.PasswordHash))
		if err != nil {
			writeError(w, err)
			return
		}
		if updated.IsZero() {
			updated = time.Now()
		}
		cutoff := revocationCutoff(updated)
		a.revoked.set(user.Username, cutoff)
		actor, _ := r.Context().Value(UserContextKey).(string)
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "IAM_USER_SESSIONS_REVOKED",
			Details: "user=" + user.Username + " tenant=" + tenant + " invalid_before_unix=" + strconv.FormatInt(cutoff, 10),
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":         "revoked",
			"username":       user.Username,
			"revoked_before": time.Unix(cutoff, 0).UTC().Format(time.RFC3339),
			"invalid_before": cutoff,
			"tenant_id":      tenant,
		})
		return
	}
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	username := rest
	if username == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required"})
		return
	}
	actor, _ := r.Context().Value(UserContextKey).(string)
	if actor == username {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot delete the currently signed-in account"})
		return
	}
	target, err := a.store.GetLocalUser(r.Context(), username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		writeError(w, err)
		return
	}
	if target.TenantID != tenant {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if target.Role == "admin" {
		users, err := a.store.ListLocalUsers(r.Context(), tenant)
		if err == nil {
			admins := 0
			for _, u := range users {
				if u.Role == "admin" && u.Status == "active" {
					admins++
				}
			}
			if admins <= 1 {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot delete the last active admin for this tenant"})
				return
			}
		}
	}
	if err := a.store.DeleteLocalUser(r.Context(), username); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{Username: actor, Action: "IAM_USER_DELETE", Details: "user=" + username + " tenant=" + tenant})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "username": username})
}

// adminAPITokens handles GET/POST/DELETE on /api/admin/api-tokens. Only token
// metadata + prefix are ever returned after creation; plaintext is shown once.
func (a *API) adminAPITokens(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	switch r.Method {
	case http.MethodGet:
		tokens, err := a.store.ListAPITokens(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, tokens)
	case http.MethodPost:
		var req struct {
			Name               string  `json:"name"`
			Role               string  `json:"role"`
			ExpiresInHours     int     `json:"expires_in_hours"`
			PermissionGroupID  *string `json:"permission_group_id"`
			RateLimitPerMinute int     `json:"rate_limit_per_minute"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.Role = strings.ToLower(strings.TrimSpace(req.Role))
		if req.Name == "" || len(req.Name) > 128 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required (max 128 chars)"})
			return
		}
		if req.Role == "" {
			req.Role = "viewer"
		}
		if !validIAMRoles[req.Role] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be viewer, operator or admin"})
			return
		}
		if req.ExpiresInHours < 0 || req.ExpiresInHours > 24*365*5 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expires_in_hours must be 0-43800"})
			return
		}
		if req.RateLimitPerMinute < 0 || req.RateLimitPerMinute > 100000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rate_limit_per_minute must be 0-100000"})
			return
		}
		var permissionGroupID *string
		if req.PermissionGroupID != nil {
			if rawGroup := strings.TrimSpace(*req.PermissionGroupID); rawGroup != "" {
				if req.Role == "admin" {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "permission groups cannot be assigned to admin API tokens"})
					return
				}
				group, gErr := a.store.GetPermissionGroup(r.Context(), tenant, rawGroup)
				if gErr != nil {
					if errors.Is(gErr, pgx.ErrNoRows) {
						writeJSON(w, http.StatusBadRequest, map[string]string{"error": "permission_group_id not found in tenant"})
						return
					}
					writeError(w, gErr)
					return
				}
				id := group.GroupID
				permissionGroupID = &id
			}
		}
		if settings, sErr := a.store.GetTenantSettings(r.Context(), tenant); sErr == nil && settings != nil && settings.MaxAPITokens > 0 {
			if count, cErr := a.store.CountAPITokensForTenant(r.Context(), tenant); cErr == nil && count >= settings.MaxAPITokens {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "tenant API-token quota reached"})
				return
			}
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			writeError(w, err)
			return
		}
		plaintext := "jn_" + hex.EncodeToString(raw)
		sum := sha256.Sum256([]byte(plaintext))
		actor, _ := r.Context().Value(UserContextKey).(string)
		tok := &store.APIToken{
			TokenID: uuid.NewString(), Name: req.Name, Prefix: plaintext[:12],
			TokenHash: hex.EncodeToString(sum[:]), Role: req.Role, TenantID: tenant,
			PermissionGroupID: permissionGroupID, CreatedBy: actor,
			RateLimitPerMinute: req.RateLimitPerMinute,
		}
		if req.ExpiresInHours > 0 {
			exp := time.Now().Add(time.Duration(req.ExpiresInHours) * time.Hour)
			tok.ExpiresAt = &exp
		}
		if err := a.store.CreateAPIToken(r.Context(), tok); err != nil {
			writeError(w, err)
			return
		}
		groupDetail := "none"
		if permissionGroupID != nil {
			groupDetail = *permissionGroupID
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "IAM_API_TOKEN_CREATE",
			Details: "token_id=" + tok.TokenID + " name=" + tok.Name + " role=" + tok.Role + " tenant=" + tenant + " prefix=" + tok.Prefix + " permission_group=" + groupDetail + " rate_limit_per_minute=" + strconv.Itoa(tok.RateLimitPerMinute),
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"token": plaintext, "token_id": tok.TokenID, "name": tok.Name, "prefix": tok.Prefix,
			"role": tok.Role, "tenant_id": tenant, "expires_at": tok.ExpiresAt,
			"permission_group_id":   permissionGroupID,
			"rate_limit_per_minute": tok.RateLimitPerMinute,
			"note":                  "store this token now; it is shown only once and only its hash is persisted",
		})
	case http.MethodDelete:
		tokenID := r.URL.Query().Get("id")
		if tokenID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id is required"})
			return
		}
		revoked, err := a.store.RevokeAPIToken(r.Context(), tokenID, tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if !revoked {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "active API token not found"})
			return
		}
		actor, _ := r.Context().Value(UserContextKey).(string)
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "IAM_API_TOKEN_REVOKE", Details: "token_id=" + tokenID + " tenant=" + tenant})
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "token_id": tokenID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// adminAPITokenByID handles POST /api/admin/api-tokens/{token_id}/rotate and
// PATCH /api/admin/api-tokens/{token_id} (per-token rate limit update).
func (a *API) adminAPITokenByID(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/admin/api-tokens/")
	if r.Method == http.MethodPatch {
		tokenID, err := url.PathUnescape(strings.Trim(rest, "/"))
		if err != nil || strings.TrimSpace(tokenID) == "" || strings.Contains(tokenID, "/") || len(tokenID) > 128 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "API token not found"})
			return
		}
		var req struct {
			RateLimitPerMinute *int `json:"rate_limit_per_minute"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if req.RateLimitPerMinute == nil || *req.RateLimitPerMinute < 0 || *req.RateLimitPerMinute > 100000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rate_limit_per_minute is required and must be 0-100000"})
			return
		}
		tenant := TenantFromContext(r.Context())
		updated, uerr := a.store.UpdateAPITokenRateLimit(r.Context(), tenant, tokenID, *req.RateLimitPerMinute)
		if uerr != nil {
			if errors.Is(uerr, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "API token not found"})
				return
			}
			writeError(w, uerr)
			return
		}
		actor, _ := r.Context().Value(UserContextKey).(string)
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "IAM_API_TOKEN_QUOTA_UPDATE",
			Details: "token_id=" + updated.TokenID + " name=" + updated.Name + " rate_limit_per_minute=" + strconv.Itoa(updated.RateLimitPerMinute) + " tenant=" + tenant,
		})
		writeJSON(w, http.StatusOK, updated)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasSuffix(rest, "/rotate") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "API token not found"})
		return
	}
	tokenID, err := url.PathUnescape(strings.TrimSuffix(rest, "/rotate"))
	if err != nil || strings.TrimSpace(tokenID) == "" || strings.Contains(tokenID, "/") || len(tokenID) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "API token not found"})
		return
	}
	tenant := TenantFromContext(r.Context())
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		writeError(w, err)
		return
	}
	plaintext := "jn_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plaintext))
	rotated, err := a.store.RotateAPIToken(r.Context(), tokenID, tenant, hex.EncodeToString(sum[:]), plaintext[:12])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "active API token not found"})
			return
		}
		writeError(w, err)
		return
	}
	actor, _ := r.Context().Value(UserContextKey).(string)
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "IAM_API_TOKEN_ROTATE",
		Details: "token_id=" + rotated.TokenID + " name=" + rotated.Name + " role=" + rotated.Role + " tenant=" + tenant + " prefix=" + rotated.Prefix,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"token": plaintext, "token_id": rotated.TokenID, "name": rotated.Name, "prefix": rotated.Prefix,
		"role": rotated.Role, "tenant_id": rotated.TenantID, "expires_at": rotated.ExpiresAt,
		"permission_group_id":   rotated.PermissionGroupID,
		"rate_limit_per_minute": rotated.RateLimitPerMinute,
		"note":                  "store this rotated token now; the previous token is immediately invalid and only the new hash is persisted",
	})
}

func (a *API) currentLocalUser(w http.ResponseWriter, r *http.Request) (*store.LocalUser, bool) {
	username, _ := r.Context().Value(UserContextKey).(string)
	if username == "" || strings.HasPrefix(username, "api-token:") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "MFA management requires a signed-in local user"})
		return nil, false
	}
	u, err := a.store.GetLocalUser(r.Context(), username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "MFA management requires an administrator-created local user account"})
			return nil, false
		}
		writeError(w, err)
		return nil, false
	}
	return u, true
}

// mfaEnroll starts TOTP enrollment for the signed-in local user.
func (a *API) mfaEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.currentLocalUser(w, r)
	if !ok {
		return
	}
	if u.MFAEnabled {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "multi-factor authentication is already enabled; disable it first (requires current password and code)"})
		return
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.SetLocalUserMFA(r.Context(), u.Username, secret, false); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_uri": totp.ProvisioningURI("Janus CryptoBOM", u.Username, secret),
		"mfa_enabled": false,
		"note":        "confirm with POST /api/auth/mfa/verify (code + current password) to enable",
	})
}

type mfaRequest struct {
	Code     string `json:"code"`
	Password string `json:"password"`
}

// mfaVerify confirms enrollment and enables TOTP MFA.
func (a *API) mfaVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.currentLocalUser(w, r)
	if !ok {
		return
	}
	var req mfaRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if u.MFASecret == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "call /api/auth/mfa/enroll first"})
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)); err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "password is incorrect"})
		return
	}
	if !totp.Verify(u.MFASecret, req.Code, time.Now(), 1) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid authentication code"})
		return
	}
	if err := a.store.SetLocalUserMFA(r.Context(), u.Username, u.MFASecret, true); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{Username: u.Username, Action: "MFA_ENABLED", Details: "method=totp"})
	writeJSON(w, http.StatusOK, map[string]any{"mfa_enabled": true})
}

// mfaDisable disables TOTP MFA after password (and current code if enabled) verification.
func (a *API) mfaDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.currentLocalUser(w, r)
	if !ok {
		return
	}
	var req mfaRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)); err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "password is incorrect"})
		return
	}
	if u.MFAEnabled && !totp.Verify(u.MFASecret, req.Code, time.Now(), 1) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid authentication code"})
		return
	}
	if err := a.store.SetLocalUserMFA(r.Context(), u.Username, "", false); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{Username: u.Username, Action: "MFA_DISABLED", Details: "method=totp"})
	writeJSON(w, http.StatusOK, map[string]any{"mfa_enabled": false})
}
