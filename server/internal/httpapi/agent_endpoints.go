package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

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
