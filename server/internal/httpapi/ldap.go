package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/ldapdir"
	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/store"
)

var ldapUsernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

type ldapConfigResponse struct {
	Configured bool `json:"configured"`
	ldapdir.Config
}

func ldapConfigFromStore(c *store.TenantLDAPConfig) ldapdir.Config {
	if c == nil {
		return ldapdir.Config{}
	}
	mappings := c.GroupRoleMappings
	if mappings == nil {
		mappings = map[string]string{}
	}
	return ldapdir.Config{
		TenantID: c.TenantID, Enabled: c.Enabled, URL: c.URL, StartTLS: c.StartTLS,
		BindDN: c.BindDN, BaseDN: c.BaseDN, UserFilter: c.UserFilter,
		UsernameAttribute: c.UsernameAttribute, EmailAttribute: c.EmailAttribute,
		DisplayNameAttribute: c.DisplayNameAttribute, GroupAttribute: c.GroupAttribute,
		DefaultRole: c.DefaultRole, GroupRoleMappings: mappings,
		UpdatedBy: c.UpdatedBy, UpdatedAt: c.UpdatedAt,
		BindPasswordConfigured: c.BindPasswordCiphertext != "",
		LastSyncAt:             c.LastSyncAt, LastSyncStatus: c.LastSyncStatus, LastSyncError: c.LastSyncError,
		LastSyncCreated: c.LastSyncCreated, LastSyncUpdated: c.LastSyncUpdated,
		LastSyncDisabled: c.LastSyncDisabled, LastSyncSkipped: c.LastSyncSkipped, LastSyncSeen: c.LastSyncSeen,
	}
}

func maskLDAPConfig(cfg ldapdir.Config) ldapdir.Config {
	if cfg.BindPassword != "" || cfg.BindPasswordConfigured {
		cfg.BindPasswordConfigured = true
		cfg.BindPassword = maskedSecret
	}
	return cfg
}

func (a *API) ldapDirectoryClient() ldapdir.Client {
	if a.ldapClient != nil {
		return a.ldapClient
	}
	return ldapdir.DefaultClient()
}

func (a *API) loadLDAPConfig(ctx context.Context, tenant string) (*ldapdir.Config, *store.TenantLDAPConfig, error) {
	stored, err := a.store.GetTenantLDAPConfig(ctx, tenant)
	if err != nil {
		return nil, nil, err
	}
	cfg := ldapConfigFromStore(stored)
	if stored.BindPasswordCiphertext != "" {
		plain, decryptErr := decryptTenantSecret(a.tenantSecretKey(), stored.BindPasswordCiphertext)
		if decryptErr != nil {
			return nil, stored, errors.New("stored LDAP bind password could not be decrypted")
		}
		cfg.BindPassword = plain
	}
	return &cfg, stored, nil
}

// adminLDAPConfig handles GET/PUT/DELETE /api/admin/ldap-config.
func (a *API) adminLDAPConfig(w http.ResponseWriter, r *http.Request) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		stored, err := a.store.GetTenantLDAPConfig(r.Context(), tenant)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				cfg := ldapdir.DefaultConfig()
				cfg.Enabled = false
				writeJSON(w, http.StatusOK, ldapConfigResponse{Configured: false, Config: cfg})
				return
			}
			writeError(w, err)
			return
		}
		cfg := maskLDAPConfig(ldapConfigFromStore(stored))
		writeJSON(w, http.StatusOK, ldapConfigResponse{Configured: true, Config: cfg})
	case http.MethodPut:
		cfg := ldapdir.DefaultConfig()
		cfg.Enabled = false
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		existing, err := a.store.GetTenantLDAPConfig(r.Context(), tenant)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		if cfg.BindPassword == "" || cfg.BindPassword == maskedSecret {
			if existing != nil && existing.BindPasswordCiphertext != "" {
				cfg.BindPassword = "existing"
			} else {
				cfg.BindPassword = ""
			}
		}
		cfg = ldapdir.NormalizeConfig(cfg)
		if err := ldapdir.ValidateConfig(cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if cfg.Enabled && cfg.BindDN != "" && cfg.BindPassword == "" && (existing == nil || existing.BindPasswordCiphertext == "") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bind_password is required when bind_dn is set"})
			return
		}
		ciphertext := ""
		switch {
		case cfg.BindPassword == "existing" && existing != nil:
			ciphertext = existing.BindPasswordCiphertext
			cfg.BindPassword = ""
		case cfg.BindPassword != "":
			enc, encErr := encryptTenantSecret(a.tenantSecretKey(), cfg.BindPassword)
			if encErr != nil {
				writeError(w, encErr)
				return
			}
			ciphertext = enc
		}
		saved, err := a.store.UpsertTenantLDAPConfig(r.Context(), &store.TenantLDAPConfig{
			TenantID: tenant, Enabled: cfg.Enabled, URL: cfg.URL, StartTLS: cfg.StartTLS,
			BindDN: cfg.BindDN, BindPasswordCiphertext: ciphertext, BaseDN: cfg.BaseDN,
			UserFilter: cfg.UserFilter, UsernameAttribute: cfg.UsernameAttribute,
			EmailAttribute: cfg.EmailAttribute, DisplayNameAttribute: cfg.DisplayNameAttribute,
			GroupAttribute: cfg.GroupAttribute, DefaultRole: cfg.DefaultRole,
			GroupRoleMappings: cfg.GroupRoleMappings, UpdatedBy: actor,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "LDAP_CONFIG_UPDATE",
			Details: fmt.Sprintf("enabled=%t url=%s base_dn=%s bind_dn=%s password_configured=%t role_mappings=%d tenant=%s",
				saved.Enabled, saved.URL, saved.BaseDN, saved.BindDN,
				saved.BindPasswordCiphertext != "", len(saved.GroupRoleMappings), tenant),
		})
		view := maskLDAPConfig(ldapConfigFromStore(saved))
		writeJSON(w, http.StatusOK, ldapConfigResponse{Configured: true, Config: view})
	case http.MethodDelete:
		deleted, err := a.store.DeleteTenantLDAPConfig(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "LDAP configuration not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "LDAP_CONFIG_DELETE", Details: "tenant=" + tenant})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

type ldapLoginRequest struct {
	Tenant   string `json:"tenant"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// ldapLogin handles POST /api/auth/ldap/login: authenticate against the
// tenant's LDAP/AD directory, JIT-provision the local account and mint a JWT.
func (a *API) ldapLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req ldapLoginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	tenant := strings.TrimSpace(req.Tenant)
	if tenant == "" {
		tenant = config.DefaultTenant
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username and password are required"})
		return
	}
	stored, err := a.store.GetTenantLDAPConfig(r.Context(), tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "LDAP is not enabled for this tenant"})
			return
		}
		writeError(w, err)
		return
	}
	if !stored.Enabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "LDAP is not enabled for this tenant"})
		return
	}
	cfg, _, err := a.loadLDAPConfig(r.Context(), tenant)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := ldapdir.ValidateConfig(*cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	entry, err := a.ldapDirectoryClient().Authenticate(r.Context(), *cfg, username, req.Password)
	if err != nil {
		if errors.Is(err, ldapdir.ErrInvalidCredentials) || errors.Is(err, ldapdir.ErrUserNotFound) {
			loginAudit(a.store, r, username, tenant, false, "ldap_invalid")
			metrics.ObserveAuthFailure("login_failed")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
			return
		}
		slog.Warn("LDAP login directory failure", "tenant", tenant, "error", err)
		loginAudit(a.store, r, username, tenant, false, "ldap_unavailable")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "LDAP directory unavailable"})
		return
	}
	if entry == nil || !ldapUsernameRE.MatchString(strings.TrimSpace(entry.Username)) {
		loginAudit(a.store, r, username, tenant, false, "ldap_invalid_record")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid LDAP user record"})
		return
	}
	if tenantLoginBlocked(r.Context(), a.store, tenant) {
		loginAudit(a.store, r, entry.Username, tenant, false, "tenant_archived")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant is archived"})
		return
	}
	role := ldapdir.RoleForGroups(*cfg, entry.Groups)
	profile := &store.LDAPUserProfile{
		Username: entry.Username, TenantID: tenant, DirectoryDN: entry.DN,
		Email: entry.Email, DisplayName: entry.DisplayName, Groups: entry.Groups,
	}
	if _, err := a.store.UpsertLDAPUser(r.Context(), tenant, profile, role); err != nil {
		if errors.Is(err, store.ErrLDAPLocalConflict) {
			loginAudit(a.store, r, entry.Username, tenant, false, "ldap_local_conflict")
			metrics.ObserveAuthFailure("login_failed")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "username conflicts with a local account"})
			return
		}
		writeError(w, err)
		return
	}
	local, err := a.store.GetLocalUser(r.Context(), entry.Username)
	if err != nil {
		writeError(w, err)
		return
	}
	if local.TenantID != tenant {
		loginAudit(a.store, r, entry.Username, tenant, false, "ldap_tenant_conflict")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "username conflicts with a local account"})
		return
	}
	if local.Status != "active" {
		loginAudit(a.store, r, entry.Username, tenant, false, "account_"+local.Status)
		metrics.ObserveAuthFailure("login_failed")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account is not active"})
		return
	}
	permissionGroupID := ""
	departmentID := ""
	var permissions []string
	if local.PermissionGroupID != nil && *local.PermissionGroupID != "" {
		if group, gErr := a.store.GetPermissionGroup(r.Context(), tenant, *local.PermissionGroupID); gErr == nil && group != nil {
			permissionGroupID = group.GroupID
			departmentID = group.DepartmentID
			permissions = group.Permissions
		}
	}
	token, err := generateTokenScopedUntil(entry.Username, local.Role, tenant, permissionGroupID, departmentID, permissions, time.Time{}, a.jwtSecret)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = a.store.RecordLoginSuccess(r.Context(), entry.Username)
	loginAudit(a.store, r, entry.Username, tenant, true, "ldap")
	resp := LoginResponse{Token: token, Role: local.Role}
	if permissionGroupID != "" {
		resp.Scoped = true
		resp.PermissionGroup = permissionGroupID
		resp.DepartmentID = departmentID
		resp.Permissions = permissions
	}
	writeJSON(w, http.StatusOK, resp)
}

// adminLDAPSync handles POST /api/admin/ldap/sync: enumerate the directory,
// provision/update LDAP users, disable missing LDAP users and record counts.
func (a *API) adminLDAPSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	actor := auditActor(r)
	stored, err := a.store.GetTenantLDAPConfig(r.Context(), tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "LDAP is not configured for this tenant"})
			return
		}
		writeError(w, err)
		return
	}
	if !stored.Enabled {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "LDAP is not enabled for this tenant"})
		return
	}
	cfg, _, err := a.loadLDAPConfig(r.Context(), tenant)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := ldapdir.ValidateConfig(*cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	entries, err := a.ldapDirectoryClient().ListUsers(r.Context(), *cfg)
	if err != nil {
		msg := truncateRunes("ldap list failed: "+err.Error(), 256)
		_ = a.store.RecordTenantLDAPSync(r.Context(), tenant, "error", msg, 0, 0, 0, 0, 0, now)
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "LDAP_SYNC",
			Details: fmt.Sprintf("success=false error=%s tenant=%s", msg, tenant),
		})
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "LDAP sync failed"})
		return
	}
	byUsername := map[string]ldapdir.Entry{}
	skipped := 0
	for _, entry := range entries {
		username := strings.TrimSpace(entry.Username)
		if !ldapUsernameRE.MatchString(username) {
			skipped++
			continue
		}
		entry.Username = username
		byUsername[username] = entry
	}
	usernames := make([]string, 0, len(byUsername))
	for username := range byUsername {
		usernames = append(usernames, username)
	}
	sort.Strings(usernames)
	created, updated := 0, 0
	for _, username := range usernames {
		entry := byUsername[username]
		role := ldapdir.RoleForGroups(*cfg, entry.Groups)
		profile := &store.LDAPUserProfile{
			Username: username, TenantID: tenant, DirectoryDN: entry.DN,
			Email: entry.Email, DisplayName: entry.DisplayName, Groups: entry.Groups,
		}
		wasCreated, upsertErr := a.store.UpsertLDAPUser(r.Context(), tenant, profile, role)
		if upsertErr != nil {
			if errors.Is(upsertErr, store.ErrLDAPLocalConflict) {
				skipped++
				continue
			}
			_ = a.store.RecordTenantLDAPSync(r.Context(), tenant, "error", truncateRunes(upsertErr.Error(), 256), 0, 0, 0, skipped, len(usernames), now)
			writeError(w, upsertErr)
			return
		}
		if wasCreated {
			created++
		} else {
			updated++
		}
	}
	disabledUsernames, err := a.store.DisableLDAPUsersNotIn(r.Context(), tenant, usernames)
	if err != nil {
		_ = a.store.RecordTenantLDAPSync(r.Context(), tenant, "error", truncateRunes(err.Error(), 256), created, updated, 0, skipped, len(usernames), now)
		writeError(w, err)
		return
	}
	for _, username := range disabledUsernames {
		if user, uErr := a.store.GetLocalUser(r.Context(), username); uErr == nil && user != nil {
			a.revokeUserSessions(r.Context(), user)
		}
	}
	syncedAt := time.Now().UTC()
	if err := a.store.RecordTenantLDAPSync(r.Context(), tenant, "synced", "", created, updated, len(disabledUsernames), skipped, len(usernames), syncedAt); err != nil {
		writeError(w, err)
		return
	}
	details := fmt.Sprintf("success=true seen=%d created=%d updated=%d disabled=%d skipped=%d tenant=%s",
		len(usernames), created, updated, len(disabledUsernames), skipped, tenant)
	a.insertAudit(r, &store.AuditLog{Username: actor, Action: "LDAP_SYNC", Details: details})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "synced", "provider": "ldap", "seen": len(usernames),
		"created": created, "updated": updated, "disabled": len(disabledUsernames),
		"skipped": skipped, "synced_at": syncedAt,
	})
}
