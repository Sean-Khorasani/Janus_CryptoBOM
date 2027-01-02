package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/version"
)

type fleetHealthAlert struct {
	Rule     string         `json:"rule"`
	Severity string         `json:"severity"`
	Message  string         `json:"message"`
	Details  map[string]any `json:"details,omitempty"`
}

type fleetAgentHealth struct {
	HostUUID         string             `json:"host_uuid"`
	Hostname         string             `json:"hostname,omitempty"`
	OSName           string             `json:"os_name,omitempty"`
	AgentVersion     string             `json:"agent_version,omitempty"`
	Status           string             `json:"status,omitempty"`
	LifecycleStatus  string             `json:"lifecycle_status,omitempty"`
	LastSeen         time.Time          `json:"last_seen"`
	Stalled          bool               `json:"stalled"`
	Quarantined      bool               `json:"quarantined"`
	QuarantineReason string             `json:"quarantine_reason,omitempty"`
	QuarantinedBy    string             `json:"quarantined_by,omitempty"`
	QuarantinedAt    *time.Time         `json:"quarantined_at,omitempty"`
	CommandTotal24h  int                `json:"command_total_24h"`
	CommandFailed24h int                `json:"command_failed_24h"`
	Healthy          bool               `json:"healthy"`
	Alerts           []fleetHealthAlert `json:"alerts"`
}

type fleetHealthSummary struct {
	Total           int `json:"total"`
	Healthy         int `json:"healthy"`
	Stalled         int `json:"stalled"`
	Quarantined     int `json:"quarantined"`
	VersionDrift    int `json:"version_drift"`
	CommandFailures int `json:"command_failures"`
	Alerts          int `json:"alerts"`
}

type fleetHealthResponse struct {
	GeneratedAt        time.Time          `json:"generated_at"`
	TenantID           string             `json:"tenant_id"`
	RecommendedVersion string             `json:"recommended_version"`
	Summary            fleetHealthSummary `json:"summary"`
	Agents             []fleetAgentHealth `json:"agents"`
}

// fleetHealth handles GET /api/fleet/health: tenant-scoped agent health
// snapshots with alert rules for stalled agents, version drift, command
// failure rates and active quarantine.
func (a *API) fleetHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	now := time.Now().UTC()
	snapshots, err := a.store.ListAgentHealthForTenant(r.Context(), tenant, now.Add(-24*time.Hour))
	if err != nil {
		writeError(w, err)
		return
	}
	recommended := version.Version
	resp := fleetHealthResponse{
		GeneratedAt: now, TenantID: tenant, RecommendedVersion: recommended,
		Agents: []fleetAgentHealth{},
	}
	for _, snap := range snapshots {
		agent := fleetAgentHealth{
			HostUUID: snap.HostUUID, Hostname: snap.Hostname, OSName: snap.OSName,
			AgentVersion: snap.AgentVersion, Status: snap.Status,
			LifecycleStatus: snap.LifecycleStatus, LastSeen: snap.LastSeen,
			Stalled: snap.Stalled, Quarantined: snap.Quarantined || snap.LifecycleStatus == "quarantined",
			QuarantineReason: snap.QuarantineReason, QuarantinedBy: snap.QuarantinedBy,
			QuarantinedAt: snap.QuarantinedAt, CommandTotal24h: snap.CommandTotal,
			CommandFailed24h: snap.CommandFailed, Alerts: []fleetHealthAlert{},
		}
		if agent.Stalled {
			agent.Alerts = append(agent.Alerts, fleetHealthAlert{
				Rule: "agent_stalled", Severity: "high",
				Message: fmt.Sprintf("agent last seen at %s is outside the stall window", snap.LastSeen.UTC().Format(time.RFC3339)),
				Details: map[string]any{"last_seen": snap.LastSeen},
			})
			resp.Summary.Stalled++
		}
		if recommended != "" && snap.AgentVersion != recommended {
			msg := fmt.Sprintf("agent version %q differs from recommended %s", snap.AgentVersion, recommended)
			agent.Alerts = append(agent.Alerts, fleetHealthAlert{
				Rule: "agent_version_drift", Severity: "medium", Message: msg,
				Details: map[string]any{"agent_version": snap.AgentVersion, "recommended_version": recommended},
			})
			resp.Summary.VersionDrift++
		}
		if snap.CommandFailed > 0 && (snap.CommandFailed >= 3 || (snap.CommandTotal >= 2 && snap.CommandFailed*2 > snap.CommandTotal)) {
			agent.Alerts = append(agent.Alerts, fleetHealthAlert{
				Rule: "agent_command_failures", Severity: "high",
				Message: fmt.Sprintf("%d of %d janus-agent commands failed in the last 24h", snap.CommandFailed, snap.CommandTotal),
				Details: map[string]any{"failed": snap.CommandFailed, "total": snap.CommandTotal, "window": "24h"},
			})
			resp.Summary.CommandFailures++
		}
		if agent.Quarantined {
			msg := "agent is quarantined; command delivery is paused"
			if agent.QuarantineReason != "" {
				msg += ": " + agent.QuarantineReason
			}
			details := map[string]any{}
			if snap.QuarantinedBy != "" {
				details["quarantined_by"] = snap.QuarantinedBy
			}
			if snap.QuarantinedAt != nil {
				details["quarantined_at"] = snap.QuarantinedAt
			}
			agent.Alerts = append(agent.Alerts, fleetHealthAlert{
				Rule: "agent_quarantined", Severity: "medium", Message: msg, Details: details,
			})
			resp.Summary.Quarantined++
		}
		agent.Healthy = len(agent.Alerts) == 0
		if agent.Healthy {
			resp.Summary.Healthy++
		}
		resp.Summary.Alerts += len(agent.Alerts)
		resp.Summary.Total++
		resp.Agents = append(resp.Agents, agent)
	}
	writeJSON(w, http.StatusOK, resp)
}

// agentQuarantine handles POST /api/agents/{id}/quarantine: marks one
// tenant-scoped agent quarantined so command delivery pauses until release.
func (a *API) agentQuarantine(w http.ResponseWriter, r *http.Request, hostUUID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > 500 || hasControlRune(reason) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reason must be at most 500 characters without control characters"})
		return
	}
	now := time.Now().UTC()
	if err := a.store.QuarantineAgent(r.Context(), tenant, hostUUID, reason, auditActor(r), now); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
			return
		}
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r), Action: "AGENT_QUARANTINE",
		Details: fmt.Sprintf("host_uuid=%s reason=%s tenant=%s", hostUUID, reason, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"host_uuid": hostUUID, "quarantined": true, "reason": reason,
		"quarantined_by": auditActor(r), "quarantined_at": now,
	})
}

// agentQuarantineRelease handles POST /api/agents/{id}/quarantine/release.
func (a *API) agentQuarantineRelease(w http.ResponseWriter, r *http.Request, hostUUID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	now := time.Now().UTC()
	released, err := a.store.ReleaseAgentQuarantine(r.Context(), tenant, hostUUID, auditActor(r), now)
	if err != nil {
		writeError(w, err)
		return
	}
	if !released {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent is not quarantined or not found in tenant"})
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r), Action: "AGENT_QUARANTINE_RELEASE",
		Details: fmt.Sprintf("host_uuid=%s tenant=%s", hostUUID, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{"host_uuid": hostUUID, "quarantined": false, "released_at": now})
}

type diagnosticRedactionRule struct {
	re          *regexp.Regexp
	replacement string
}

var diagnosticRedactionRules = []diagnosticRedactionRule{
	{regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}`), "${1}<redacted>"},
	{regexp.MustCompile(`(?i)((?:api[_-]?key|token|secret|client[_-]?secret|password|passwd|pwd|passphrase|credential|credentials|authorization|cookie|session[_-]?id|access[_-]?token|refresh[_-]?token)\s*[=:]\s*)["']?[^\s"',;]+`), "${1}<redacted>"},
	{regexp.MustCompile(`(?i)([a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@`), "${1}<redacted>@"},
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), "<redacted-private-key>"},
	{regexp.MustCompile(`sk-[A-Za-z0-9_-]{16,}`), "<redacted>"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`), "<redacted>"},
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`), "<redacted>"},
	{regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), "<redacted>"},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "<redacted>"},
	{regexp.MustCompile(`\bjn_[A-Za-z0-9_-]{16,}\b`), "<redacted>"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "<redacted>"},
	{regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`), "<redacted-email>"},
}

// redactDiagnosticText strips credentials and private keys from diagnostics
// text and returns the redacted string with the replacement count.
func redactDiagnosticText(text string) (string, int) {
	out := text
	total := 0
	for _, rule := range diagnosticRedactionRules {
		matches := rule.re.FindAllStringIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		total += len(matches)
		out = rule.re.ReplaceAllString(out, rule.replacement)
	}
	return out, total
}

type agentDiagnosticsBundle struct {
	GeneratedAt           time.Time              `json:"generated_at"`
	TenantID              string                 `json:"tenant_id"`
	HostUUID              string                 `json:"host_uuid"`
	Hostname              string                 `json:"hostname,omitempty"`
	OSName                string                 `json:"os_name,omitempty"`
	OSVersion             string                 `json:"os_version,omitempty"`
	AgentVersion          string                 `json:"agent_version,omitempty"`
	LastSeen              time.Time              `json:"last_seen"`
	LifecycleStatus       string                 `json:"lifecycle_status,omitempty"`
	Quarantined           bool                   `json:"quarantined"`
	QuarantineReason      string                 `json:"quarantine_reason,omitempty"`
	QuarantinedBy         string                 `json:"quarantined_by,omitempty"`
	CommandTotal24h       int                    `json:"command_total_24h"`
	CommandFailed24h      int                    `json:"command_failed_24h"`
	ScanConfig            *store.AgentScanConfig `json:"scan_config"`
	Diagnostics           string                 `json:"diagnostics"`
	DiagnosticsRedactions int                    `json:"diagnostics_redactions"`
}

// agentDiagnosticsBundle handles GET /api/agents/{id}/diagnostics/bundle:
// operator/admin diagnostic bundle containing sanitized asset/config state and
// redacted diagnostics logs.
func (a *API) agentDiagnosticsBundle(w http.ResponseWriter, r *http.Request, hostUUID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	asset, err := a.store.AgentByID(r.Context(), hostUUID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
			return
		}
		writeError(w, err)
		return
	}
	if owner, terr := a.store.AssetTenant(r.Context(), hostUUID); terr == nil && owner != "" && owner != tenant {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
		return
	}
	now := time.Now().UTC()
	snapshots, err := a.store.ListAgentHealthForTenant(r.Context(), tenant, now.Add(-24*time.Hour))
	if err != nil {
		writeError(w, err)
		return
	}
	var snap *store.AgentHealthSnapshot
	for i := range snapshots {
		if snapshots[i].HostUUID == hostUUID {
			snap = &snapshots[i]
			break
		}
	}
	cfg, err := a.store.GetAgentScanConfig(r.Context(), hostUUID)
	if err != nil {
		writeError(w, err)
		return
	}
	logs, err := a.store.GetAgentDiagnostics(r.Context(), hostUUID)
	if err != nil {
		writeError(w, err)
		return
	}
	redacted, redactions := redactDiagnosticText(logs)
	bundle := agentDiagnosticsBundle{
		GeneratedAt: now, TenantID: tenant, HostUUID: hostUUID,
		Hostname: asset.Hostname, OSName: asset.OSName, OSVersion: asset.OSVersion,
		AgentVersion: asset.AgentVersion, LastSeen: asset.LastSeen,
		ScanConfig: cfg, Diagnostics: redacted, DiagnosticsRedactions: redactions,
	}
	if snap != nil {
		bundle.LifecycleStatus = snap.LifecycleStatus
		bundle.Quarantined = snap.Quarantined || snap.LifecycleStatus == "quarantined"
		bundle.QuarantineReason = snap.QuarantineReason
		bundle.QuarantinedBy = snap.QuarantinedBy
		bundle.CommandTotal24h = snap.CommandTotal
		bundle.CommandFailed24h = snap.CommandFailed
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r), Action: "AGENT_DIAGNOSTICS_BUNDLE",
		Details: fmt.Sprintf("host_uuid=%s redactions=%d tenant=%s", hostUUID, redactions, tenant),
	})
	writeJSON(w, http.StatusOK, bundle)
}
