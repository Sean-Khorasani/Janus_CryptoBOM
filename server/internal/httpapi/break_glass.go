package httpapi

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/store"
)

type breakGlassRequest struct {
	Reason     string `json:"reason"`
	TTLMinutes int    `json:"ttl_minutes"`
}

type breakGlassAccountView struct {
	store.BreakGlassAccount
	Status string `json:"status"`
	Active bool   `json:"active"`
}

func breakGlassStatus(account store.BreakGlassAccount, now time.Time) (string, bool) {
	if account.RevokedAt != nil {
		return "revoked", false
	}
	if !account.ExpiresAt.After(now) {
		return "expired", false
	}
	return "active", true
}

func randomBreakGlassUsername() (string, error) {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "breakglass-" + hex.EncodeToString(buf), nil
}

func randomBreakGlassPassword() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// adminBreakGlass handles GET (list) and POST (mint) /api/admin/break-glass.
func (a *API) adminBreakGlass(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	switch r.Method {
	case http.MethodGet:
		accounts, err := a.store.ListBreakGlassAccounts(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		now := time.Now().UTC()
		views := make([]breakGlassAccountView, 0, len(accounts))
		for _, account := range accounts {
			status, active := breakGlassStatus(account, now)
			views = append(views, breakGlassAccountView{BreakGlassAccount: account, Status: status, Active: active})
		}
		writeJSON(w, http.StatusOK, views)
	case http.MethodPost:
		var req breakGlassRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Reason = strings.TrimSpace(req.Reason)
		if !validRiskText(req.Reason, 256, false, false) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reason must be 1-256 characters without control characters"})
			return
		}
		if req.TTLMinutes == 0 {
			req.TTLMinutes = 60
		}
		if req.TTLMinutes < 5 || req.TTLMinutes > 240 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl_minutes must be 5-240"})
			return
		}
		if settings, sErr := a.store.GetTenantSettings(r.Context(), tenant); sErr == nil && settings != nil && settings.MaxLocalUsers > 0 {
			if count, cErr := a.store.CountLocalUsersForTenant(r.Context(), tenant); cErr == nil && count >= settings.MaxLocalUsers {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "tenant local-user quota reached"})
				return
			}
		}
		password, err := randomBreakGlassPassword()
		if err != nil {
			writeError(w, err)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, err)
			return
		}
		username := ""
		for attempt := 0; attempt < 3; attempt++ {
			candidate, uErr := randomBreakGlassUsername()
			if uErr != nil {
				writeError(w, uErr)
				return
			}
			if _, gErr := a.store.GetLocalUser(r.Context(), candidate); errors.Is(gErr, pgx.ErrNoRows) {
				username = candidate
				break
			} else if gErr != nil && !errors.Is(gErr, pgx.ErrNoRows) {
				writeError(w, gErr)
				return
			}
		}
		if username == "" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "could not allocate break-glass username"})
			return
		}
		expiresAt := time.Now().UTC().Add(time.Duration(req.TTLMinutes) * time.Minute).Truncate(time.Second)
		user := &store.LocalUser{
			Username: username, PasswordHash: string(hash), Role: "admin",
			TenantID: tenant, Status: "active",
		}
		if err := a.store.UpsertLocalUser(r.Context(), user); err != nil {
			writeError(w, err)
			return
		}
		account := &store.BreakGlassAccount{
			Username: username, TenantID: tenant, Reason: req.Reason,
			CreatedBy: actor, ExpiresAt: expiresAt,
		}
		if err := a.store.CreateBreakGlassAccount(r.Context(), account); err != nil {
			_ = a.store.DeleteLocalUser(r.Context(), username)
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "IAM_BREAK_GLASS_CREATE",
			Details: fmt.Sprintf("username=%s tenant=%s expires_at=%s reason=%s", username, tenant, expiresAt.Format(time.RFC3339), req.Reason),
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"username": username, "password": password, "role": "admin",
			"reason": req.Reason, "expires_at": expiresAt, "created_by": actor,
		})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// adminBreakGlassItem handles DELETE /api/admin/break-glass/{username}.
func (a *API) adminBreakGlassItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	raw := strings.TrimPrefix(r.URL.Path, "/api/admin/break-glass/")
	username, err := url.PathUnescape(raw)
	if err != nil || strings.TrimSpace(username) == "" || strings.Contains(username, "/") || len(username) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "break-glass account not found"})
		return
	}
	account, err := a.store.GetBreakGlassAccount(r.Context(), username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "break-glass account not found"})
			return
		}
		writeError(w, err)
		return
	}
	if account.TenantID != tenant {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "break-glass account not found"})
		return
	}
	if account.RevokedAt != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "break-glass account already revoked"})
		return
	}
	local, err := a.store.GetLocalUser(r.Context(), username)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		writeError(w, err)
		return
	}
	if local != nil {
		_ = a.revokeUserSessions(r.Context(), local)
	}
	revokedAt := time.Now().UTC()
	revoked, err := a.store.RevokeBreakGlassAccount(r.Context(), tenant, username, revokedAt)
	if err != nil {
		writeError(w, err)
		return
	}
	if !revoked {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "break-glass account already revoked"})
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "IAM_BREAK_GLASS_REVOKE",
		Details: fmt.Sprintf("username=%s tenant=%s", username, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{"status": "revoked", "username": username, "revoked_at": revokedAt})
}
