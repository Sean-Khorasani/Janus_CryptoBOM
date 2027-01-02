package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"

	pb "github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

// agentRoutes serves /api/agents/{id}[/sub] — the per-agent detail, scan history,
// connection history, scan config, and command (Rescan) endpoints the fleet UI
// relies on (UX-002). These were never registered, so the Rescan button, Configure
// modal, and agent-detail drawer 404'd end-to-end. Every handler is backed by an
// existing Store interface method; no schema or store changes are needed.
//
// Routing (stdlib mux gives us the "/api/agents/" subtree):
//
//	GET  /api/agents/{id}                      -> agent detail
//	GET  /api/agents/{id}/scans                -> scan history
//	GET  /api/agents/{id}/connections          -> connection sessions
//	GET  /api/agents/{id}/config               -> per-agent scan config
//	PUT  /api/agents/{id}/config               -> update per-agent scan config
//	POST /api/agents/{id}/commands             -> enqueue a command (scan-now)
//	GET  /api/agents/{id}/commands/{commandId} -> command status
func (a *API) agentRoutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/agents/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "agent id required"})
		return
	}
	hostUUID := parts[0]
	sub := ""
	if len(parts) > 1 {
		sub = parts[1]
	}

	// Tenant isolation (WP-020): a caller may only reach hosts in its own tenant. We
	// resolve the asset's tenant once here so every per-host sub-route is covered; an
	// unknown host falls through to the handlers (which return 404 themselves).
	if tenant := TenantFromContext(r.Context()); tenant != "" {
		owner, err := a.store.AssetTenant(r.Context(), hostUUID)
		if err == nil && owner != "" && owner != tenant {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
			return
		}
	}

	switch sub {
	case "":
		a.agentDetail(w, r, hostUUID)
	case "scans":
		a.agentScans(w, r, hostUUID)
	case "connections":
		a.agentConnections(w, r, hostUUID)
	case "config":
		a.agentConfig(w, r, hostUUID)
	case "commands":
		if len(parts) >= 3 && parts[2] != "" {
			a.agentCommandStatus(w, r, hostUUID, parts[2])
			return
		}
		a.agentEnqueueCommand(w, r, hostUUID)
	case "quarantine":
		if len(parts) >= 3 && parts[2] == "release" {
			a.agentQuarantineRelease(w, r, hostUUID)
			return
		}
		a.agentQuarantine(w, r, hostUUID)
	case "diagnostics":
		if len(parts) >= 3 && parts[2] == "bundle" {
			a.agentDiagnosticsBundle(w, r, hostUUID)
			return
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

// agentMutationAllowed gates state-changing agent operations (rescan, config save)
// to operator/admin, mirroring the RequireRole policy used elsewhere.
func agentMutationAllowed(r *http.Request) bool {
	return canWriteRequest(r)
}

func (a *API) agentDetail(w http.ResponseWriter, r *http.Request, hostUUID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	asset, err := a.store.AgentByID(r.Context(), hostUUID)
	if err != nil {
		writeError(w, err)
		return
	}
	if asset == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
		return
	}
	writeJSON(w, http.StatusOK, asset)
}

func (a *API) agentScans(w http.ResponseWriter, r *http.Request, hostUUID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	params := store.ScanQueryParams{
		QueryParams: store.QueryParams{Limit: intParam(r, "limit", 50), Offset: intParam(r, "offset", 0)},
		HostUUID:    hostUUID,
	}
	scans, total, err := a.store.ScanRuns(r.Context(), params)
	if err != nil {
		writeError(w, err)
		return
	}
	if scans == nil {
		scans = []store.ScanRun{}
	}
	w.Header().Set("X-Total-Count", intStr(total))
	writeJSON(w, http.StatusOK, scans)
}

func (a *API) agentConnections(w http.ResponseWriter, r *http.Request, hostUUID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	params := store.QueryParams{Limit: intParam(r, "limit", 50), Offset: intParam(r, "offset", 0)}
	sessions, total, err := a.store.ConnectionHistory(r.Context(), hostUUID, params)
	if err != nil {
		writeError(w, err)
		return
	}
	if sessions == nil {
		sessions = []store.ConnectionSession{}
	}
	w.Header().Set("X-Total-Count", intStr(total))
	writeJSON(w, http.StatusOK, sessions)
}

func (a *API) agentConfig(w http.ResponseWriter, r *http.Request, hostUUID string) {
	switch r.Method {
	case http.MethodGet:
		cfg, err := a.store.GetAgentScanConfig(r.Context(), hostUUID)
		if err != nil {
			writeError(w, err)
			return
		}
		applyHostConsentToScanConfig(cfg, a.tenantSettingsForHost(r.Context(), hostUUID))
		writeJSON(w, http.StatusOK, cfg)
	case http.MethodPut:
		if !agentMutationAllowed(r) {
			http.Error(w, "forbidden: operator or admin role required", http.StatusForbidden)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<16))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		var cfg store.AgentScanConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		var present map[string]json.RawMessage
		_ = json.Unmarshal(raw, &present)
		if _, ok := present["enable_binary_analysis"]; !ok {
			cfg.EnableBinaryAnalysis = true
			if existing, err := a.store.GetAgentScanConfig(r.Context(), hostUUID); err == nil && existing != nil && existing.Configured {
				cfg.EnableBinaryAnalysis = existing.EnableBinaryAnalysis
			}
		}
		settings := a.tenantSettingsForHost(r.Context(), hostUUID)
		if settings != nil {
			if cfg.EnableBinaryAnalysis && !settings.ConsentBinaryAnalysis {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "binary analysis consent is disabled for this tenant",
					"code":  "consent_required",
				})
				return
			}
			if cfg.EnableProcessMemoryScraping && !settings.ConsentMemoryScraping {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "process-memory scraping consent is disabled for this tenant",
					"code":  "consent_required",
				})
				return
			}
		}
		cfg.HostUUID = hostUUID
		cfg.Configured = true
		username, _ := r.Context().Value(UserContextKey).(string)
		cfg.UpdatedBy = username
		if err := a.store.UpdateAgentScanConfig(r.Context(), &cfg); err != nil {
			writeError(w, err)
			return
		}
		// Re-read so the response carries the authoritative version/updated_at
		// written by the store (used by the UI to track applied-version drift).
		stored, err := a.store.GetAgentScanConfig(r.Context(), hostUUID)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: username, Action: "AGENT_CONFIG_UPDATE", Details: "host_uuid=" + hostUUID,
		})
		writeJSON(w, http.StatusOK, stored)
	case http.MethodDelete:
		// Rollback to local agent configuration: clear the server-side override so
		// the agent restores its local janus-agent.toml on the next config poll.
		if !agentMutationAllowed(r) {
			http.Error(w, "forbidden: operator or admin role required", http.StatusForbidden)
			return
		}
		username, _ := r.Context().Value(UserContextKey).(string)
		if err := a.store.DeleteAgentScanConfig(r.Context(), hostUUID); err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: username, Action: "AGENT_CONFIG_ROLLBACK", Details: "host_uuid=" + hostUUID,
		})
		writeJSON(w, http.StatusOK, map[string]any{"host_uuid": hostUUID, "configured": false, "message": "Server config cleared; agent reverts to local config on next poll"})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// agentEnqueueCommand queues a command for the agent to drain over gRPC. Only the
// "scan-now" command is supported; the agent recognizes it by
// target_service="janus-agent" + migration_profile="scan-now" and triggers a scan
// without requiring an HMAC signature (it never reaches the mutation path).
func (a *API) agentEnqueueCommand(w http.ResponseWriter, r *http.Request, hostUUID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !agentMutationAllowed(r) {
		http.Error(w, "forbidden: operator or admin role required", http.StatusForbidden)
		return
	}
	var req struct {
		Command string `json:"command"`
		Path    string `json:"path"` // optional, for scan-target
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	// UX-001 scan control verbs. The agent recognizes these by
	// target_service="janus-agent" + migration_profile=<verb>; none reach the
	// HMAC-signed mutation path.
	allowed := map[string]bool{
		"scan-now": true, "scan-pause": true, "scan-resume": true,
		"scan-cancel": true, "scan-target": true, "upgrade": true,
		"rollback-upgrade": true,
	}
	if !allowed[req.Command] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported command; expected scan-now|scan-pause|scan-resume|scan-cancel|scan-target|upgrade|rollback-upgrade"})
		return
	}
	if req.Command == "scan-target" && strings.TrimSpace(req.Path) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scan-target requires a non-empty path"})
		return
	}
	commandID := uuid.NewString()
	cmd := &pb.MigrationCommand{
		CommandId:        commandID,
		HostUuid:         hostUUID,
		TargetService:    "janus-agent",
		MigrationProfile: req.Command,
		ConfigPath:       req.Path, // carries the target path for scan-target
		DryRun:           false,
	}
	if err := a.store.EnqueueAgentCommand(r.Context(), cmd); err != nil {
		writeError(w, err)
		return
	}
	username, _ := r.Context().Value(UserContextKey).(string)
	a.insertAudit(r, &store.AuditLog{
		Username: username, Action: "AGENT_SCAN_CONTROL", Details: "host_uuid=" + hostUUID + " command=" + req.Command + " command_id=" + commandID,
	})
	writeJSON(w, http.StatusAccepted, map[string]string{
		"command_id": commandID,
		"command":    req.Command,
		"message":    "Command queued for delivery to the agent",
	})
}

func (a *API) agentCommandStatus(w http.ResponseWriter, r *http.Request, hostUUID, commandID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	cmd, err := a.store.AgentCommand(r.Context(), hostUUID, commandID)
	if err != nil {
		writeError(w, err)
		return
	}
	if cmd == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "command not found"})
		return
	}
	writeJSON(w, http.StatusOK, cmd)
}
