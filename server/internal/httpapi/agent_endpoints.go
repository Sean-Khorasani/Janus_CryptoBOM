package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/agentauth"
	"github.com/janus-cbom/janus/server/internal/store"
)

// hashEnrollmentToken stores only a SHA-256 digest of enrollment tokens.
func hashEnrollmentToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// agentEnroll serves POST /api/agent/enroll. It is intentionally reachable
// without a dashboard JWT: the single-use, TTL-bounded enrollment token is the
// credential. A valid token is atomically consumed and exchanged for a unique
// derived per-agent identity bound to the supplied host_uuid; the shared
// signing key never needs to be copied to the host. Tokens are tenant/label
// scoped, host-bindable, expire, and reject replay/revocation.
func (a *API) agentEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if len(a.cfg.AgentKeyMaster) == 0 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent enrollment is not configured; set JANUS_AGENT_KEY_MASTER[_FILE] on the server"})
		return
	}
	var req struct {
		EnrollmentToken string `json:"enrollment_token"`
		HostUUID        string `json:"host_uuid"`
		Label           string `json:"label"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	token := strings.TrimSpace(req.EnrollmentToken)
	hostUUID := strings.TrimSpace(req.HostUUID)
	if token == "" || hostUUID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "enrollment_token and host_uuid are required"})
		return
	}
	if len(token) < 32 || len(token) > 256 || len(hostUUID) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid enrollment token or host_uuid"})
		return
	}
	agentID := uuid.NewString()
	key, err := agentauth.DeriveKey(a.cfg.AgentKeyMaster, agentID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not derive agent key"})
		return
	}
	label := strings.TrimSpace(req.Label)
	if len(label) > 128 {
		label = label[:128]
	}
	tok, err := a.store.RedeemAgentEnrollmentToken(r.Context(), hashEnrollmentToken(token), hostUUID, agentID, label)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid, expired, revoked or already-used enrollment token"})
			return
		}
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: tok.CreatedBy,
		Action:   "AGENT_ENROLLED",
		Details:  fmt.Sprintf("agent_id=%s host_uuid=%s tenant=%s token_id=%s", agentID, hostUUID, tok.TenantID, tok.TokenID),
	})
	writeJSON(w, http.StatusCreated, map[string]string{
		"agent_id":  agentID,
		"agent_key": hex.EncodeToString(key),
		"host_uuid": hostUUID,
		"tenant_id": tok.TenantID,
		"key_mode":  "derived",
	})
}

// agentRemoteConfig serves GET /api/agent/config?host_uuid=... - the per-agent
// scan configuration the dashboard's Configure modal saves through
// PUT /api/agents/{id}/config. AuthMiddleware authenticates this route with the
// shared agent token (or per-agent HMAC headers when AgentAuthMode=per-agent)
// before the handler runs. The agent only applies the returned values when
// `configured` is true, which keeps its local janus-agent.toml authoritative
// until an operator explicitly saves a server-side configuration. Responses
// carry a monotonically increasing `version` that the agent echoes back via
// POST /api/agent/config-ack once applied (or if validation fails).
func (a *API) agentRemoteConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	hostUUID := r.URL.Query().Get("host_uuid")
	if hostUUID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid is required"})
		return
	}
	cfg, err := a.store.GetAgentScanConfig(r.Context(), hostUUID)
	if err != nil {
		writeError(w, err)
		return
	}
	applyHostConsentToScanConfig(cfg, a.tenantSettingsForHost(r.Context(), hostUUID))
	// Push the active tenant containment policy with every config response so
	// agents enforce denied algorithms locally even when no scan-config override
	// is saved (configured=false still carries policy_version/denied_algorithms).
	hostTenant := "default"
	if owner, terr := a.store.AssetTenant(r.Context(), hostUUID); terr == nil && owner != "" {
		hostTenant = owner
	}
	profile := a.activeProfileForTenantID(r.Context(), hostTenant)
	cfg.PolicyVersion = profile.Version
	cfg.DeniedAlgorithms = mergeDeniedAlgorithms(profile.DeniedAlgorithms)
	quarantined, quarantineReason, qerr := a.store.ActiveAgentQuarantine(r.Context(), hostUUID)
	if qerr != nil {
		writeError(w, qerr)
		return
	}
	cfg.Quarantined = quarantined
	cfg.QuarantineReason = ""
	if quarantined {
		cfg.QuarantineReason = quarantineReason
	}
	trafficVersion, trafficBlocks, terr := a.activeCrisisTrafficPolicyForTenant(r.Context(), hostTenant)
	if terr != nil {
		writeError(w, terr)
		return
	}
	cfg.TrafficPolicyVersion = trafficVersion
	cfg.TrafficBlocks = trafficBlocks
	if len(a.cfg.CommandSigningKey) > 0 {
		if entries, perr := a.store.ListPluginRegistryForTenant(r.Context(), hostTenant); perr == nil {
			cfg.PluginRegistryVersion, cfg.Plugins = buildRemotePluginManifests(entries, a.cfg.CommandSigningKey)
		}
	}
	writeJSON(w, http.StatusOK, cfg)
}

// agentScanCommand serves GET /api/agent/scan-command?host_uuid=... - the
// agent's control poll while it waits or scans. It atomically claims queued
// scan-control commands (marking them delivered so neither another replica nor
// the gRPC stream duplicates them) and returns their verb payloads; 204 means
// nothing is pending. The agent executes the verb and acknowledges the outcome
// through POST /api/agent/command-ack.
func (a *API) agentScanCommand(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	hostUUID := r.URL.Query().Get("host_uuid")
	if hostUUID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid is required"})
		return
	}
	commands, err := a.store.ClaimAgentCommands(r.Context(), hostUUID)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(commands) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, commands)
}

// agentCommandAck serves POST /api/agent/command-ack?host_uuid=... and records
// the terminal result of a claimed scan-control command. The command must
// belong to the authenticated host.
func (a *API) agentCommandAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	hostUUID := r.URL.Query().Get("host_uuid")
	if hostUUID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid is required"})
		return
	}
	var req struct {
		CommandID string `json:"command_id"`
		Success   bool   `json:"success"`
		Output    string `json:"output"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if strings.TrimSpace(req.CommandID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "command_id is required"})
		return
	}
	if len(req.Output) > 4096 {
		req.Output = req.Output[:4096]
	}
	if err := a.store.AckAgentCommand(r.Context(), hostUUID, req.CommandID, req.Success, req.Output); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "command not found for host"})
			return
		}
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

// agentConfigAck serves POST /api/agent/config-ack?host_uuid=... so the agent
// can report the config version it applied and any validation error. This
// drives the applied-version/drift indicator in the Configure dialog.
func (a *API) agentConfigAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	hostUUID := r.URL.Query().Get("host_uuid")
	if hostUUID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid is required"})
		return
	}
	var req struct {
		Version int64  `json:"version"`
		Error   string `json:"error"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Version <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "version must be positive"})
		return
	}
	if len(req.Error) > 4096 {
		req.Error = req.Error[:4096]
	}
	if err := a.store.AckAgentScanConfig(r.Context(), hostUUID, req.Version, req.Error); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}
