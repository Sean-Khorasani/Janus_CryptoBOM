package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

var (
	pluginNamePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	pluginVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,31}$`)
)

type pluginRegistryRequest struct {
	PluginID       string   `json:"plugin_id"`
	Name           string   `json:"name"`
	Version        string   `json:"version"`
	Description    string   `json:"description"`
	Command        string   `json:"command"`
	Args           []string `json:"args"`
	TimeoutSeconds *int     `json:"timeout_seconds"`
	MaxMemoryMB    *int     `json:"max_memory_mb"`
	MaxCPUPercent  *int     `json:"max_cpu_percent"`
	Enabled        *bool    `json:"enabled"`
}

func pluginRegistryHealth(e store.PluginRegistryEntry, now time.Time) string {
	if !e.Enabled {
		return "disabled"
	}
	if e.AgentsReporting == 0 {
		return "no_data"
	}
	if e.LastReportedAt == nil || now.Sub(*e.LastReportedAt) > 30*24*time.Hour {
		return "stale"
	}
	return "healthy"
}

func pluginManifestTOML(e store.PluginRegistryEntry) string {
	args := make([]string, len(e.Args))
	for i, arg := range e.Args {
		args[i] = strconv.Quote(arg)
	}
	return fmt.Sprintf("name = %s\ncommand = %s\nargs = [%s]\ntimeout_seconds = %d\nmax_memory_mb = %d\nmax_cpu_percent = %d\n",
		strconv.Quote(e.Name), strconv.Quote(e.Command), strings.Join(args, ", "),
		e.TimeoutSeconds, e.MaxMemoryMB, e.MaxCPUPercent)
}

func pluginEntryFromRequest(req pluginRegistryRequest, existing *store.PluginRegistryEntry, actor string) (store.PluginRegistryEntry, string) {
	name := strings.TrimSpace(req.Name)
	if !pluginNamePattern.MatchString(name) {
		return store.PluginRegistryEntry{}, "name must be 1-64 characters matching [A-Za-z0-9][A-Za-z0-9_.-]*"
	}
	version := strings.TrimSpace(req.Version)
	if !pluginVersionPattern.MatchString(version) {
		return store.PluginRegistryEntry{}, "version must be 1-32 characters matching [A-Za-z0-9][A-Za-z0-9_.+-]*"
	}
	description := strings.TrimSpace(req.Description)
	if utf8.RuneCountInString(description) > 500 || hasControlRune(description) {
		return store.PluginRegistryEntry{}, "description must be at most 500 characters without control characters"
	}
	command := strings.TrimSpace(req.Command)
	if command == "" || utf8.RuneCountInString(command) > 512 || hasControlRune(command) {
		return store.PluginRegistryEntry{}, "command is required and must be at most 512 characters without control characters"
	}
	if len(req.Args) > 32 {
		return store.PluginRegistryEntry{}, "args must contain at most 32 entries"
	}
	args := make([]string, 0, len(req.Args))
	for _, raw := range req.Args {
		if utf8.RuneCountInString(raw) > 512 || hasControlRune(raw) {
			return store.PluginRegistryEntry{}, "each arg must be at most 512 characters without control characters"
		}
		args = append(args, raw)
	}
	timeout := 30
	if req.TimeoutSeconds != nil && *req.TimeoutSeconds != 0 {
		timeout = *req.TimeoutSeconds
	}
	if timeout < 1 || timeout > 3600 {
		return store.PluginRegistryEntry{}, "timeout_seconds must be between 1 and 3600"
	}
	memory := 512
	if req.MaxMemoryMB != nil && *req.MaxMemoryMB != 0 {
		memory = *req.MaxMemoryMB
	}
	if memory < 64 || memory > 65536 {
		return store.PluginRegistryEntry{}, "max_memory_mb must be between 64 and 65536"
	}
	cpu := 50
	if req.MaxCPUPercent != nil && *req.MaxCPUPercent != 0 {
		cpu = *req.MaxCPUPercent
	}
	if cpu < 1 || cpu > 100 {
		return store.PluginRegistryEntry{}, "max_cpu_percent must be between 1 and 100"
	}
	enabled := true
	if existing != nil {
		enabled = existing.Enabled
	}
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return store.PluginRegistryEntry{
		PluginID: strings.TrimSpace(req.PluginID), Name: name, Version: version,
		Description: description, Command: command, Args: args,
		TimeoutSeconds: timeout, MaxMemoryMB: memory, MaxCPUPercent: cpu,
		Enabled: enabled, CreatedBy: actor,
	}, ""
}

// fleetPlugins handles GET/POST/DELETE /api/fleet/plugins.
func (a *API) fleetPlugins(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	now := time.Now().UTC()
	annotate := func(list []store.PluginRegistryEntry) {
		for i := range list {
			list[i].Health = pluginRegistryHealth(list[i], now)
		}
	}
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListPluginRegistryForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.PluginRegistryEntry{}
		}
		annotate(list)
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req pluginRegistryRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		pluginID := strings.TrimSpace(req.PluginID)
		var existing *store.PluginRegistryEntry
		if pluginID != "" {
			current, err := a.store.GetPluginRegistryEntryForTenant(r.Context(), tenant, pluginID)
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "plugin not found in tenant"})
					return
				}
				writeError(w, err)
				return
			}
			existing = current
		}
		entry, msg := pluginEntryFromRequest(req, existing, auditActor(r))
		if msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		list, err := a.store.ListPluginRegistryForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		for _, other := range list {
			if other.PluginID != entry.PluginID && other.Name == entry.Name && other.Version == entry.Version {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "plugin name/version already exists in tenant"})
				return
			}
		}
		if err := a.store.UpsertPluginRegistryEntryForTenant(r.Context(), tenant, &entry); err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "plugin name/version already exists in tenant"})
				return
			}
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "plugin not found in tenant"})
				return
			}
			writeError(w, err)
			return
		}
		saved, err := a.store.GetPluginRegistryEntryForTenant(r.Context(), tenant, entry.PluginID)
		if err != nil {
			writeError(w, err)
			return
		}
		saved.Health = pluginRegistryHealth(*saved, now)
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "PLUGIN_REGISTRY_SAVE",
			Details: fmt.Sprintf("plugin_id=%s name=%s version=%s enabled=%t command=%s args=%d timeout=%d memory=%d cpu=%d tenant=%s",
				saved.PluginID, saved.Name, saved.Version, saved.Enabled, saved.Command, len(saved.Args),
				saved.TimeoutSeconds, saved.MaxMemoryMB, saved.MaxCPUPercent, tenant),
		})
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		pluginID := strings.TrimSpace(r.URL.Query().Get("id"))
		if pluginID == "" {
			pluginID = strings.TrimSpace(r.URL.Query().Get("plugin_id"))
		}
		if pluginID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id parameter required"})
			return
		}
		deleted, err := a.store.DeletePluginRegistryEntryForTenant(r.Context(), tenant, pluginID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "plugin not found in tenant"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "PLUGIN_REGISTRY_DELETE",
			Details: fmt.Sprintf("plugin_id=%s tenant=%s", pluginID, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "plugin_id": pluginID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// buildRemotePluginManifests renders and signs enabled tenant plugin registry
// entries for agent distribution through /api/agent/config. It returns an empty
// version/list when no key is configured or no enabled plugins exist.
func buildRemotePluginManifests(entries []store.PluginRegistryEntry, key []byte) (string, []store.AgentRemotePlugin) {
	if len(key) == 0 {
		return "", nil
	}
	digest := sha256.New()
	out := []store.AgentRemotePlugin{}
	for _, entry := range entries {
		if !entry.Enabled {
			continue
		}
		manifest := pluginManifestTOML(entry)
		sum := sha256.Sum256([]byte(manifest))
		_, _ = fmt.Fprintf(digest, "%s\x00%s\x00%x\n", entry.Name, entry.Version, sum)
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(manifest))
		out = append(out, store.AgentRemotePlugin{
			Name: entry.Name, Version: entry.Version, ManifestTOML: manifest,
			SHA256: hex.EncodeToString(sum[:]), Signature: hex.EncodeToString(mac.Sum(nil)),
		})
	}
	if len(out) == 0 {
		return "", nil
	}
	return "plugins-" + hex.EncodeToString(digest.Sum(nil))[:16], out
}

type pluginManifestResponse struct {
	PluginID           string    `json:"plugin_id"`
	Name               string    `json:"name"`
	Version            string    `json:"version"`
	Enabled            bool      `json:"enabled"`
	ManifestTOML       string    `json:"manifest_toml"`
	SHA256             string    `json:"sha256"`
	Signature          string    `json:"signature"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	KeySource          string    `json:"key_source"`
	SignedAt           time.Time `json:"signed_at"`
}

// fleetPluginByID handles GET /api/fleet/plugins/{id}/manifest.
func (a *API) fleetPluginByID(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/fleet/plugins/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "manifest" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "plugin route not found"})
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	pluginID, err := url.PathUnescape(parts[0])
	if err != nil || pluginID == "" || strings.Contains(pluginID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "plugin not found"})
		return
	}
	entry, err := a.store.GetPluginRegistryEntryForTenant(r.Context(), tenant, pluginID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "plugin not found in tenant"})
			return
		}
		writeError(w, err)
		return
	}
	if len(a.cfg.CommandSigningKey) == 0 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "plugin signing key is not configured"})
		return
	}
	manifest := pluginManifestTOML(*entry)
	sum := sha256.Sum256([]byte(manifest))
	mac := hmac.New(sha256.New, a.cfg.CommandSigningKey)
	_, _ = mac.Write([]byte(manifest))
	writeJSON(w, http.StatusOK, pluginManifestResponse{
		PluginID: entry.PluginID, Name: entry.Name, Version: entry.Version, Enabled: entry.Enabled,
		ManifestTOML: manifest, SHA256: hex.EncodeToString(sum[:]),
		Signature: hex.EncodeToString(mac.Sum(nil)), SignatureAlgorithm: "hmac-sha256",
		KeySource: "command_signing_key", SignedAt: time.Now().UTC(),
	})
}
