package httpapi

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	agentlessJobCommand = "inventory"
	maxAgentlessTargets = 100
)

var agentlessHostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

func validateAgentlessName(field, raw string) (string, string) {
	value := strings.TrimSpace(raw)
	if value == "" || utf8.RuneCountInString(value) > 120 || hasControlRune(value) {
		return "", field + " is required and must be at most 120 characters without control characters"
	}
	return value, ""
}

func normalizeAgentlessPort(port int) (int, string) {
	if port == 0 {
		return 22, ""
	}
	if port < 1 || port > 65535 {
		return 0, "port must be between 1 and 65535"
	}
	return port, ""
}

func normalizeAgentlessAddress(raw string) (string, string) {
	address := strings.TrimSpace(raw)
	if address == "" || len(address) > 253 || hasControlRune(address) {
		return "", "address is required and must be at most 253 characters without control characters"
	}
	if strings.ContainsAny(address, " \t/?#@[]") {
		return "", "address must be a bare hostname or IP address (without scheme, port, path or brackets)"
	}
	if net.ParseIP(address) != nil {
		return address, ""
	}
	if strings.Contains(address, ":") {
		return "", "address must not include a port; use the port field"
	}
	if !agentlessHostnamePattern.MatchString(address) {
		return "", "address must be a valid hostname or IP address"
	}
	return address, ""
}

func normalizeHostKeyFingerprint(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "host_key_fingerprint is required (SHA256:<base64> or 64 hex characters)"
	}
	if strings.HasPrefix(raw, "SHA256:") {
		encoded := strings.TrimPrefix(raw, "SHA256:")
		decoded, err := base64.RawStdEncoding.DecodeString(encoded)
		if err != nil {
			decoded, err = base64.StdEncoding.DecodeString(encoded)
		}
		if err != nil || len(decoded) != 32 {
			return "", "host_key_fingerprint must be SHA256:<base64-encoded 32-byte digest> or 64 hex characters"
		}
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(decoded), ""
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		return "", "host_key_fingerprint must be SHA256:<base64-encoded 32-byte digest> or 64 hex characters"
	}
	return strings.ToLower(raw), ""
}

func validateAgentlessPrivateKey(secret, passphrase string) string {
	var err error
	if passphrase != "" {
		_, err = ssh.ParsePrivateKeyWithPassphrase([]byte(secret), []byte(passphrase))
	} else {
		_, err = ssh.ParsePrivateKey([]byte(secret))
	}
	if err != nil {
		return "secret is not a valid SSH private key for the given passphrase"
	}
	return ""
}

type agentlessCredentialRequest struct {
	CredentialID    string `json:"credential_id"`
	Name            string `json:"name"`
	AuthType        string `json:"auth_type"`
	Username        string `json:"username"`
	Secret          string `json:"secret"`
	Passphrase      string `json:"passphrase"`
	ClearPassphrase bool   `json:"clear_passphrase"`
}

// fleetAgentlessCredentials handles GET/POST/DELETE
// /api/fleet/agentless/credentials. Secrets are encrypted at rest with tenant
// envelope encryption and never returned in responses.
func (a *API) fleetAgentlessCredentials(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListAgentlessCredentialsForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.AgentlessCredential{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req agentlessCredentialRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 128<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		credentialID := strings.TrimSpace(req.CredentialID)
		var existing *store.AgentlessCredential
		if credentialID != "" {
			current, err := a.store.GetAgentlessCredentialForTenant(r.Context(), tenant, credentialID)
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "credential not found in tenant"})
					return
				}
				writeError(w, err)
				return
			}
			existing = current
		}
		name, msg := validateAgentlessName("name", req.Name)
		if msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		authType := strings.ToLower(strings.TrimSpace(req.AuthType))
		if authType != "ssh_password" && authType != "ssh_private_key" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "auth_type must be ssh_password or ssh_private_key"})
			return
		}
		username := strings.TrimSpace(req.Username)
		if username == "" || utf8.RuneCountInString(username) > 128 || hasControlRune(username) || strings.ContainsAny(username, " \t") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required and must be 1-128 characters without whitespace or control characters"})
			return
		}
		secretPlain := req.Secret
		if secretPlain == "" {
			if existing == nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "secret is required"})
				return
			}
			decrypted, err := a.decryptTenantField(r.Context(), tenant, existing.SecretCiphertext)
			if err != nil {
				writeError(w, err)
				return
			}
			secretPlain = decrypted
		}
		if strings.ContainsRune(secretPlain, 0) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "secret must not contain NUL characters"})
			return
		}
		if authType == "ssh_password" && len(secretPlain) > 512 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "secret must be at most 512 bytes for ssh_password"})
			return
		}
		if authType == "ssh_private_key" && len(secretPlain) > 16384 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "secret must be at most 16384 bytes for ssh_private_key"})
			return
		}
		passphrase := ""
		switch {
		case req.ClearPassphrase:
			passphrase = ""
		case req.Passphrase != "":
			passphrase = req.Passphrase
		case existing != nil && existing.PassphraseCiphertext != "":
			decrypted, err := a.decryptTenantField(r.Context(), tenant, existing.PassphraseCiphertext)
			if err != nil {
				writeError(w, err)
				return
			}
			passphrase = decrypted
		}
		if len(passphrase) > 512 || strings.ContainsRune(passphrase, 0) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "passphrase must be at most 512 bytes without NUL characters"})
			return
		}
		if authType == "ssh_private_key" {
			if msg := validateAgentlessPrivateKey(secretPlain, passphrase); msg != "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
		}
		list, err := a.store.ListAgentlessCredentialsForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		for _, other := range list {
			if other.CredentialID != credentialID && strings.EqualFold(other.Name, name) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "credential name already exists in tenant"})
				return
			}
		}
		secretCipher, err := a.encryptTenantField(r.Context(), tenant, secretPlain)
		if err != nil {
			writeError(w, err)
			return
		}
		passphraseCipher := ""
		if passphrase != "" {
			passphraseCipher, err = a.encryptTenantField(r.Context(), tenant, passphrase)
			if err != nil {
				writeError(w, err)
				return
			}
		}
		entry := store.AgentlessCredential{
			CredentialID: credentialID, Name: name, AuthType: authType, Username: username,
			SecretCiphertext: secretCipher, PassphraseCiphertext: passphraseCipher,
			CreatedBy: auditActor(r),
		}
		if err := a.store.UpsertAgentlessCredentialForTenant(r.Context(), tenant, &entry); err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "credential name already exists in tenant"})
				return
			}
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "credential not found in tenant"})
				return
			}
			writeError(w, err)
			return
		}
		saved, err := a.store.GetAgentlessCredentialForTenant(r.Context(), tenant, entry.CredentialID)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "AGENTLESS_CREDENTIAL_SAVE",
			Details: fmt.Sprintf("credential_id=%s name=%s auth_type=%s username=%s passphrase_configured=%t tenant=%s",
				saved.CredentialID, saved.Name, saved.AuthType, saved.Username, saved.PassphraseConfigured, tenant),
		})
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		credentialID := strings.TrimSpace(r.URL.Query().Get("id"))
		if credentialID == "" {
			credentialID = strings.TrimSpace(r.URL.Query().Get("credential_id"))
		}
		if credentialID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id parameter required"})
			return
		}
		deleted, err := a.store.DeleteAgentlessCredentialForTenant(r.Context(), tenant, credentialID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "credential not found in tenant"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "AGENTLESS_CREDENTIAL_DELETE",
			Details: fmt.Sprintf("credential_id=%s tenant=%s", credentialID, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "credential_id": credentialID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

type agentlessTargetRequest struct {
	TargetID           string `json:"target_id"`
	Name               string `json:"name"`
	Address            string `json:"address"`
	Port               int    `json:"port"`
	Protocol           string `json:"protocol"`
	CredentialID       string `json:"credential_id"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`
	Enabled            *bool  `json:"enabled"`
}

// fleetAgentlessTargets handles GET/POST/DELETE /api/fleet/agentless/targets.
func (a *API) fleetAgentlessTargets(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListAgentlessTargetsForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.AgentlessTarget{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req agentlessTargetRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		targetID := strings.TrimSpace(req.TargetID)
		var existing *store.AgentlessTarget
		if targetID != "" {
			current, err := a.store.GetAgentlessTargetForTenant(r.Context(), tenant, targetID)
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "target not found in tenant"})
					return
				}
				writeError(w, err)
				return
			}
			existing = current
		}
		name, msg := validateAgentlessName("name", req.Name)
		if msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		address, msg := normalizeAgentlessAddress(req.Address)
		if msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		port := req.Port
		if port == 0 && existing != nil {
			port = existing.Port
		}
		port, msg = normalizeAgentlessPort(port)
		if msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		protocol := strings.ToLower(strings.TrimSpace(req.Protocol))
		if protocol == "" {
			protocol = "ssh"
			if existing != nil && existing.Protocol != "" {
				protocol = existing.Protocol
			}
		}
		if protocol != "ssh" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "protocol must be ssh"})
			return
		}
		credentialID := strings.TrimSpace(req.CredentialID)
		if credentialID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "credential_id is required"})
			return
		}
		if _, err := a.store.GetAgentlessCredentialForTenant(r.Context(), tenant, credentialID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "credential_id must reference a credential in the caller tenant"})
				return
			}
			writeError(w, err)
			return
		}
		fingerprint, msg := normalizeHostKeyFingerprint(req.HostKeyFingerprint)
		if msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		enabled := true
		if existing != nil {
			enabled = existing.Enabled
		}
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		list, err := a.store.ListAgentlessTargetsForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		for _, other := range list {
			if other.TargetID != targetID && strings.EqualFold(other.Name, name) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "target name already exists in tenant"})
				return
			}
		}
		entry := store.AgentlessTarget{
			TargetID: targetID, Name: name, Address: address, Port: port, Protocol: protocol,
			CredentialID: credentialID, HostKeyFingerprint: fingerprint, Enabled: enabled,
			CreatedBy: auditActor(r),
		}
		if err := a.store.UpsertAgentlessTargetForTenant(r.Context(), tenant, &entry); err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "target name already exists in tenant"})
				return
			}
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "target not found in tenant"})
				return
			}
			writeError(w, err)
			return
		}
		saved, err := a.store.GetAgentlessTargetForTenant(r.Context(), tenant, entry.TargetID)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "AGENTLESS_TARGET_SAVE",
			Details: fmt.Sprintf("target_id=%s name=%s address=%s:%d protocol=%s credential_id=%s enabled=%t tenant=%s",
				saved.TargetID, saved.Name, saved.Address, saved.Port, saved.Protocol, saved.CredentialID, saved.Enabled, tenant),
		})
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		targetID := strings.TrimSpace(r.URL.Query().Get("id"))
		if targetID == "" {
			targetID = strings.TrimSpace(r.URL.Query().Get("target_id"))
		}
		if targetID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id parameter required"})
			return
		}
		deleted, err := a.store.DeleteAgentlessTargetForTenant(r.Context(), tenant, targetID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "target not found in tenant"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "AGENTLESS_TARGET_DELETE",
			Details: fmt.Sprintf("target_id=%s tenant=%s", targetID, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "target_id": targetID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

type agentlessScheduleRequest struct {
	ScheduleID      string    `json:"schedule_id"`
	Name            string    `json:"name"`
	TargetIDs       *[]string `json:"target_ids"`
	IntervalMinutes *int      `json:"interval_minutes"`
	Enabled         *bool     `json:"enabled"`
}

// fleetAgentlessSchedules handles GET/POST/DELETE
// /api/fleet/agentless/schedules.
func (a *API) fleetAgentlessSchedules(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	now := time.Now().UTC()
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListAgentlessSchedulesForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.AgentlessSchedule{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req agentlessScheduleRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		scheduleID := strings.TrimSpace(req.ScheduleID)
		var existing *store.AgentlessSchedule
		if scheduleID != "" {
			current, err := a.store.GetAgentlessScheduleForTenant(r.Context(), tenant, scheduleID)
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "schedule not found in tenant"})
					return
				}
				writeError(w, err)
				return
			}
			existing = current
		}
		name, msg := validateAgentlessName("name", req.Name)
		if msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		var rawTargets []string
		if req.TargetIDs != nil {
			rawTargets = *req.TargetIDs
		} else if existing != nil {
			rawTargets = existing.TargetIDs
		}
		if len(rawTargets) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_ids must contain at least one target id"})
			return
		}
		if len(rawTargets) > maxAgentlessTargets {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("target_ids must contain at most %d entries", maxAgentlessTargets)})
			return
		}
		targets, err := a.store.ListAgentlessTargetsForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		known := make(map[string]bool, len(targets))
		for _, target := range targets {
			known[target.TargetID] = true
		}
		targetIDs := make([]string, 0, len(rawTargets))
		seenTargets := map[string]bool{}
		for _, raw := range rawTargets {
			id := strings.TrimSpace(raw)
			if id == "" || len(id) > 128 || hasControlRune(id) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_ids entries must be non-empty identifiers without control characters"})
				return
			}
			if seenTargets[id] {
				continue
			}
			if !known[id] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown target_ids entry: " + id})
				return
			}
			seenTargets[id] = true
			targetIDs = append(targetIDs, id)
		}
		interval := 1440
		if existing != nil {
			interval = existing.IntervalMinutes
		}
		if req.IntervalMinutes != nil && *req.IntervalMinutes != 0 {
			interval = *req.IntervalMinutes
		}
		if interval < 5 || interval > 10080 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "interval_minutes must be between 5 and 10080"})
			return
		}
		enabled := true
		if existing != nil {
			enabled = existing.Enabled
		}
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		list, err := a.store.ListAgentlessSchedulesForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		for _, other := range list {
			if other.ScheduleID != scheduleID && strings.EqualFold(other.Name, name) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "schedule name already exists in tenant"})
				return
			}
		}
		nextRun := now.Add(time.Duration(interval) * time.Minute)
		entry := store.AgentlessSchedule{
			ScheduleID: scheduleID, Name: name, TargetIDs: targetIDs, IntervalMinutes: interval,
			Enabled: enabled, NextRunAt: &nextRun, CreatedBy: auditActor(r),
		}
		if err := a.store.UpsertAgentlessScheduleForTenant(r.Context(), tenant, &entry); err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "schedule name already exists in tenant"})
				return
			}
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "schedule not found in tenant"})
				return
			}
			writeError(w, err)
			return
		}
		saved, err := a.store.GetAgentlessScheduleForTenant(r.Context(), tenant, entry.ScheduleID)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "AGENTLESS_SCHEDULE_SAVE",
			Details: fmt.Sprintf("schedule_id=%s name=%s interval_minutes=%d enabled=%t targets=%d next_run_at=%s tenant=%s",
				saved.ScheduleID, saved.Name, saved.IntervalMinutes, saved.Enabled, len(saved.TargetIDs),
				nextRun.Format(time.RFC3339), tenant),
		})
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		scheduleID := strings.TrimSpace(r.URL.Query().Get("id"))
		if scheduleID == "" {
			scheduleID = strings.TrimSpace(r.URL.Query().Get("schedule_id"))
		}
		if scheduleID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id parameter required"})
			return
		}
		deleted, err := a.store.DeleteAgentlessScheduleForTenant(r.Context(), tenant, scheduleID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "schedule not found in tenant"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "AGENTLESS_SCHEDULE_DELETE",
			Details: fmt.Sprintf("schedule_id=%s tenant=%s", scheduleID, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "schedule_id": scheduleID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// fleetAgentlessScans handles GET/POST /api/fleet/agentless/scans: list durable
// agentless jobs or enqueue a run-now job for one enabled target.
func (a *API) fleetAgentlessScans(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	switch r.Method {
	case http.MethodGet:
		limit := 50
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > 200 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be between 1 and 200"})
				return
			}
			limit = parsed
		}
		jobs, err := a.store.ListAgentlessScanJobsForTenant(r.Context(), tenant, limit)
		if err != nil {
			writeError(w, err)
			return
		}
		if jobs == nil {
			jobs = []store.AgentlessScanJob{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(jobs)))
		writeJSON(w, http.StatusOK, jobs)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req struct {
			TargetID string `json:"target_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		targetID := strings.TrimSpace(req.TargetID)
		if targetID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_id is required"})
			return
		}
		target, err := a.store.GetAgentlessTargetForTenant(r.Context(), tenant, targetID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "target not found in tenant"})
				return
			}
			writeError(w, err)
			return
		}
		if !target.Enabled {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "target is disabled"})
			return
		}
		if target.CredentialID == "" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "target has no credential assigned"})
			return
		}
		if _, err := a.store.GetAgentlessCredentialForTenant(r.Context(), tenant, target.CredentialID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "target credential is missing"})
				return
			}
			writeError(w, err)
			return
		}
		job := &store.AgentlessScanJob{
			TargetID: target.TargetID, TargetName: target.Name, Address: target.Address,
			Status: "queued", Command: agentlessJobCommand, RequestedBy: auditActor(r),
		}
		if err := a.store.CreateAgentlessScanJob(r.Context(), tenant, job); err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "AGENTLESS_SCAN_ENQUEUE",
			Details: fmt.Sprintf("job_id=%s target_id=%s target=%s command=%s tenant=%s",
				job.JobID, target.TargetID, target.Name, job.Command, tenant),
		})
		writeJSON(w, http.StatusAccepted, job)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// fleetAgentlessScanByID handles GET /api/fleet/agentless/scans/{id}.
func (a *API) fleetAgentlessScanByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/fleet/agentless/scans/"), "/")
	if rest == "" || strings.Contains(rest, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan job not found"})
		return
	}
	job, err := a.store.GetAgentlessScanJobForTenant(r.Context(), tenant, rest)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan job not found in tenant"})
			return
		}
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, job)
}
