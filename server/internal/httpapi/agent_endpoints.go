package httpapi

import (
	"net/http"
)

// agentRemoteConfig serves GET /api/agent/config?host_uuid=... — the per-agent
// scan configuration the dashboard's Configure modal saves through
// PUT /api/agents/{id}/config. AuthMiddleware authenticates this route with the
// shared agent token (or per-agent HMAC headers when AgentAuthMode=per-agent)
// before the handler runs. The agent only applies the returned values when
// `configured` is true, which keeps its local janus-agent.toml authoritative
// until an operator explicitly saves a server-side configuration.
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

// agentScanCommand serves GET /api/agent/scan-command?host_uuid=... — the
// agent's lightweight poll while it waits between scheduled scans. It peeks at
// queued agent commands without consuming them: returning 200 makes the agent
// break its wait and start a scan immediately, while the gRPC telemetry stream
// still delivers the command itself and advances its status. 204 means no
// command is pending.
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
	commands, err := a.store.DrainAgentCommands(r.Context(), hostUUID)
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
