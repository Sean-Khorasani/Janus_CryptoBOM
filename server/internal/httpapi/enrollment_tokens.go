package httpapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	defaultEnrollmentTTLMinutes = 60
	maxEnrollmentTTLMinutes     = 7 * 24 * 60
)

type enrollmentTokenView struct {
	store.AgentEnrollmentToken
	Status string `json:"status"`
}

// adminEnrollmentTokens handles GET/POST /api/admin/enrollment-tokens and
// DELETE /api/admin/enrollment-tokens?id= for the caller's tenant. Raw tokens
// are returned once at creation; only their SHA-256 hash is persisted.
func (a *API) adminEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListAgentEnrollmentTokensForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		now := time.Now()
		out := make([]enrollmentTokenView, 0, len(list))
		for _, t := range list {
			out = append(out, enrollmentTokenView{AgentEnrollmentToken: t, Status: t.Status(now)})
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		if len(a.cfg.AgentKeyMaster) == 0 {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent enrollment is not configured; set JANUS_AGENT_KEY_MASTER[_FILE] on the server"})
			return
		}
		var req struct {
			Label            string `json:"label"`
			HostUUID         string `json:"host_uuid"`
			ExpiresInMinutes int    `json:"expires_in_minutes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Label = strings.TrimSpace(req.Label)
		req.HostUUID = strings.TrimSpace(req.HostUUID)
		if len(req.Label) > 128 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label must be at most 128 characters"})
			return
		}
		if len(req.HostUUID) > 128 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid must be at most 128 characters"})
			return
		}
		ttl := req.ExpiresInMinutes
		if ttl == 0 {
			ttl = defaultEnrollmentTTLMinutes
		}
		if ttl < 1 || ttl > maxEnrollmentTTLMinutes {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expires_in_minutes must be between 1 and 10080"})
			return
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			writeError(w, err)
			return
		}
		plaintext := "jen_" + hex.EncodeToString(raw)
		tok := &store.AgentEnrollmentToken{
			TokenID:   uuid.NewString(),
			TokenHash: hashEnrollmentToken(plaintext),
			TenantID:  tenant,
			Label:     req.Label,
			HostUUID:  req.HostUUID,
			CreatedBy: actor,
			ExpiresAt: time.Now().Add(time.Duration(ttl) * time.Minute),
		}
		if err := a.store.CreateAgentEnrollmentToken(r.Context(), tok); err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "AGENT_ENROLLMENT_TOKEN_CREATE",
			Details:  "token_id=" + tok.TokenID + " tenant=" + tenant + " label=" + tok.Label + " host_uuid=" + tok.HostUUID + " expires_in_minutes=" + intStr(int64(ttl)),
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"token":      plaintext,
			"token_id":   tok.TokenID,
			"tenant_id":  tenant,
			"label":      tok.Label,
			"host_uuid":  tok.HostUUID,
			"created_by": actor,
			"created_at": tok.CreatedAt,
			"expires_at": tok.ExpiresAt,
			"status":     "active",
			"note":       "store this token now; only its SHA-256 hash is persisted. Hand it to the agent once (JANUS_ENROLLMENT_TOKEN or enrollment_token_file).",
		})
	case http.MethodDelete:
		tokenID := strings.TrimSpace(r.URL.Query().Get("id"))
		if tokenID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id is required"})
			return
		}
		if err := a.store.RevokeAgentEnrollmentTokenForTenant(r.Context(), tokenID, tenant); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "active enrollment token not found in caller tenant"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "AGENT_ENROLLMENT_TOKEN_REVOKE", Details: "token_id=" + tokenID + " tenant=" + tenant})
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "token_id": tokenID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
