package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type tenantMembershipOption struct {
	TenantID string `json:"tenant_id"`
	Role     string `json:"role"`
	Primary  bool   `json:"primary"`
	Current  bool   `json:"current"`
}

type tenantMembershipRequest struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

// adminTenantMemberships handles GET/POST /api/admin/tenant-memberships:
// additional tenant memberships granted in the caller tenant.
func (a *API) adminTenantMemberships(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = config.DefaultTenant
	}
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListTenantMembershipsForTenant(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.TenantMembership{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var req tenantMembershipRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		req.Role = strings.ToLower(strings.TrimSpace(req.Role))
		if !validRiskText(req.Username, 128, false, false) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username must be 1-128 characters without control characters"})
			return
		}
		if !validIAMRoles[req.Role] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be viewer, operator or admin"})
			return
		}
		target, err := a.store.GetLocalUser(r.Context(), req.Username)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
				return
			}
			writeError(w, err)
			return
		}
		if target.Status != "active" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "user is not active"})
			return
		}
		primaryTenant := target.TenantID
		if primaryTenant == "" {
			primaryTenant = config.DefaultTenant
		}
		if primaryTenant == tenant {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "user already belongs to this tenant"})
			return
		}
		existed := false
		if _, err := a.store.GetTenantMembership(r.Context(), req.Username, tenant); err == nil {
			existed = true
		} else if !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		actor := auditActor(r)
		saved, err := a.store.UpsertTenantMembership(r.Context(), &store.TenantMembership{
			Username: req.Username, TenantID: tenant, Role: req.Role,
		}, actor)
		if err != nil {
			writeError(w, err)
			return
		}
		action := "TENANT_MEMBERSHIP_GRANT"
		status := http.StatusCreated
		if existed {
			action = "TENANT_MEMBERSHIP_UPDATE"
			status = http.StatusOK
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: action,
			Details: fmt.Sprintf("tenant=%s username=%s role=%s", tenant, saved.Username, saved.Role),
		})
		writeJSON(w, status, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// adminTenantMembershipItem handles PUT/DELETE
// /api/admin/tenant-memberships/{username}.
func (a *API) adminTenantMembershipItem(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = config.DefaultTenant
	}
	rawUser := strings.TrimPrefix(r.URL.Path, "/api/admin/tenant-memberships/")
	username, err := url.PathUnescape(rawUser)
	if err != nil || strings.TrimSpace(username) == "" || strings.Contains(username, "/") || len(username) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "membership not found"})
		return
	}
	switch r.Method {
	case http.MethodPut:
		var req tenantMembershipRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		role := strings.ToLower(strings.TrimSpace(req.Role))
		if !validIAMRoles[role] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be viewer, operator or admin"})
			return
		}
		if _, err := a.store.GetTenantMembership(r.Context(), username, tenant); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "membership not found"})
				return
			}
			writeError(w, err)
			return
		}
		actor := auditActor(r)
		saved, err := a.store.UpsertTenantMembership(r.Context(), &store.TenantMembership{
			Username: username, TenantID: tenant, Role: role,
		}, actor)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "TENANT_MEMBERSHIP_UPDATE",
			Details: fmt.Sprintf("tenant=%s username=%s role=%s", tenant, saved.Username, saved.Role),
		})
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		deleted, err := a.store.DeleteTenantMembership(r.Context(), tenant, username)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "membership not found"})
			return
		}
		actor := auditActor(r)
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "TENANT_MEMBERSHIP_REVOKE",
			Details: fmt.Sprintf("tenant=%s username=%s", tenant, username),
		})
		writeJSON(w, http.StatusOK, map[string]any{"status": "revoked", "username": username, "tenant_id": tenant})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// authMemberships returns the caller's primary tenant plus any additional
// tenant memberships available for switching.
func (a *API) authMemberships(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	username, _ := r.Context().Value(UserContextKey).(string)
	role, _ := r.Context().Value(RoleContextKey).(string)
	currentTenant := TenantFromContext(r.Context())
	local, err := a.store.GetLocalUser(r.Context(), username)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		writeError(w, err)
		return
	}
	options := []tenantMembershipOption{}
	if local == nil {
		if tenant := currentTenant; tenant != "" {
			options = append(options, tenantMembershipOption{
				TenantID: tenant, Role: role, Primary: true, Current: true,
			})
		}
	} else {
		primaryTenant := local.TenantID
		if primaryTenant == "" {
			primaryTenant = config.DefaultTenant
		}
		options = append(options, tenantMembershipOption{
			TenantID: primaryTenant, Role: local.Role, Primary: true, Current: primaryTenant == currentTenant,
		})
		memberships, err := a.store.ListTenantMembershipsForUser(r.Context(), local.Username)
		if err != nil {
			writeError(w, err)
			return
		}
		for _, m := range memberships {
			if m.TenantID == primaryTenant {
				continue
			}
			options = append(options, tenantMembershipOption{
				TenantID: m.TenantID, Role: m.Role, Primary: false, Current: m.TenantID == currentTenant,
			})
		}
	}
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(options)))
	writeJSON(w, http.StatusOK, options)
}

// authSwitchTenant handles POST /api/auth/switch-tenant: mints a fresh JWT
// scoped to another tenant only when the local user has primary access or an
// explicit active membership there.
func (a *API) authSwitchTenant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	authHeader := r.Header.Get("Authorization")
	if parts := strings.SplitN(authHeader, " ", 2); len(parts) == 2 && strings.HasPrefix(parts[1], "jn_") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant switching requires a local user session"})
		return
	}
	var req struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	target := strings.TrimSpace(req.TenantID)
	if !validRiskText(target, 128, false, false) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tenant_id is required"})
		return
	}
	username, _ := r.Context().Value(UserContextKey).(string)
	local, err := a.store.GetLocalUser(r.Context(), username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant switching requires a local user session"})
			return
		}
		writeError(w, err)
		return
	}
	if local.Status != "active" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account is not active"})
		return
	}
	primaryTenant := local.TenantID
	if primaryTenant == "" {
		primaryTenant = config.DefaultTenant
	}
	targetRole := ""
	if target == primaryTenant {
		targetRole = local.Role
	} else {
		membership, err := a.store.GetTenantMembership(r.Context(), username, target)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "not a member of tenant"})
				return
			}
			writeError(w, err)
			return
		}
		targetRole = membership.Role
	}
	if !validIAMRoles[targetRole] {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "membership role is invalid"})
		return
	}
	if tenantLoginBlocked(r.Context(), a.store, target) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant is archived"})
		return
	}
	permissionGroupID := ""
	departmentID := ""
	var permissions []string
	if target == primaryTenant && local.PermissionGroupID != nil && *local.PermissionGroupID != "" {
		if group, gErr := a.store.GetPermissionGroup(r.Context(), target, *local.PermissionGroupID); gErr == nil && group != nil {
			permissionGroupID = group.GroupID
			departmentID = group.DepartmentID
			permissions = group.Permissions
		}
	}
	token, err := GenerateTokenScopedWithDepartment(username, targetRole, target, permissionGroupID, departmentID, permissions, a.jwtSecret)
	if err != nil {
		writeError(w, err)
		return
	}
	fromTenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "TENANT_SWITCH",
		Details: fmt.Sprintf("from=%s to=%s role=%s", fromTenant, target, targetRole),
	})
	resp := map[string]any{
		"token": token, "role": targetRole, "username": username, "tenant_id": target,
	}
	if permissionGroupID != "" {
		resp["scoped"] = true
		resp["permission_group"] = permissionGroupID
		if departmentID != "" {
			resp["department_id"] = departmentID
		}
		resp["permissions"] = permissions
	}
	writeJSON(w, http.StatusOK, resp)
}
