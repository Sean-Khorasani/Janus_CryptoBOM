package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/janus-cbom/janus/server/internal/store"
)

type permissionGroupRequest struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	DepartmentID string   `json:"department_id"`
	Permissions  []string `json:"permissions"`
}

var departmentScopedPermissions = map[string]bool{
	"inventory:read":  true,
	"inventory:write": true,
	"findings:read":   true,
	"findings:write":  true,
	"cases:read":      true,
	"cases:write":     true,
}

func validateDepartmentScopedPermissions(departmentID string, permissions []string) string {
	if departmentID == "" {
		return ""
	}
	for _, permission := range permissions {
		if !departmentScopedPermissions[permission] {
			return "department-scoped permission groups only support inventory:read, inventory:write, findings:read, findings:write, cases:read and cases:write"
		}
	}
	return ""
}

func (a *API) validatePermissionGroupDepartment(r *http.Request, tenant, departmentID string) (int, string) {
	if departmentID == "" {
		return 0, ""
	}
	if _, err := a.store.GetDepartment(r.Context(), tenant, departmentID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return http.StatusBadRequest, "unknown department_id for tenant"
		}
		return http.StatusInternalServerError, "failed to validate department_id"
	}
	return 0, ""
}

func parsePermissionGroupRequest(r *http.Request) (*permissionGroupRequest, string) {
	var req permissionGroupRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		return nil, "invalid JSON body"
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Description = strings.TrimSpace(req.Description)
	req.DepartmentID = strings.TrimSpace(req.DepartmentID)
	if !validRiskText(req.DepartmentID, 128, true, false) {
		return nil, "department_id must be at most 128 characters without control characters"
	}
	if !validRiskText(req.Name, 64, false, false) {
		return nil, "name must be 1-64 characters without control characters"
	}
	if !validRiskText(req.Description, 256, true, false) {
		return nil, "description must be at most 256 characters without control characters"
	}
	seen := map[string]bool{}
	perms := make([]string, 0, len(req.Permissions))
	for _, raw := range req.Permissions {
		p := strings.TrimSpace(raw)
		if p == "" || seen[p] {
			continue
		}
		if !validPermissions[p] {
			return nil, fmt.Sprintf("unknown permission %q", p)
		}
		seen[p] = true
		perms = append(perms, p)
	}
	if len(perms) > len(PermissionCatalog) {
		return nil, "too many permissions"
	}
	sort.Strings(perms)
	req.Permissions = perms
	return &req, ""
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// adminPermissions handles GET /api/admin/permissions (static permission catalog).
func (a *API) adminPermissions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": PermissionCatalog})
}

// adminPermissionGroups handles GET/POST /api/admin/permission-groups.
func (a *API) adminPermissionGroups(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	switch r.Method {
	case http.MethodGet:
		groups, err := a.store.ListPermissionGroups(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if groups == nil {
			groups = []store.PermissionGroup{}
		}
		writeJSON(w, http.StatusOK, groups)
	case http.MethodPost:
		req, problem := parsePermissionGroupRequest(r)
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		if problem := validateDepartmentScopedPermissions(req.DepartmentID, req.Permissions); problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		if status, problem := a.validatePermissionGroupDepartment(r, tenant, req.DepartmentID); problem != "" {
			writeJSON(w, status, map[string]string{"error": problem})
			return
		}
		group, err := a.store.CreatePermissionGroup(r.Context(), &store.PermissionGroup{
			TenantID: tenant, Name: req.Name, Description: req.Description,
			DepartmentID: req.DepartmentID, Permissions: req.Permissions, CreatedBy: actor,
		})
		if err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "permission group name already exists"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "IAM_PERMISSION_GROUP_CREATE",
			Details: fmt.Sprintf("group_id=%s name=%s department_id=%s permissions=%s", group.GroupID, group.Name, group.DepartmentID, strings.Join(group.Permissions, ",")),
		})
		writeJSON(w, http.StatusCreated, group)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// adminPermissionGroupItem handles GET/PUT/DELETE /api/admin/permission-groups/{id}.
func (a *API) adminPermissionGroupItem(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	rawID := strings.TrimPrefix(r.URL.Path, "/api/admin/permission-groups/")
	groupID, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(groupID) == "" || strings.Contains(groupID, "/") || len(groupID) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "permission group not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		group, err := a.store.GetPermissionGroup(r.Context(), tenant, groupID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "permission group not found"})
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, group)
	case http.MethodPut:
		existing, err := a.store.GetPermissionGroup(r.Context(), tenant, groupID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "permission group not found"})
				return
			}
			writeError(w, err)
			return
		}
		req, problem := parsePermissionGroupRequest(r)
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		if problem := validateDepartmentScopedPermissions(req.DepartmentID, req.Permissions); problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		if status, problem := a.validatePermissionGroupDepartment(r, tenant, req.DepartmentID); problem != "" {
			writeJSON(w, status, map[string]string{"error": problem})
			return
		}
		updated, err := a.store.UpdatePermissionGroup(r.Context(), &store.PermissionGroup{
			GroupID: existing.GroupID, TenantID: tenant, Name: req.Name,
			Description: req.Description, DepartmentID: req.DepartmentID, Permissions: req.Permissions,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "permission group not found"})
				return
			}
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "permission group name already exists"})
				return
			}
			writeError(w, err)
			return
		}
		revoked := 0
		if users, uErr := a.store.ListLocalUsersByPermissionGroup(r.Context(), tenant, updated.GroupID); uErr == nil {
			for i := range users {
				if a.revokeUserSessions(r.Context(), &users[i]) {
					revoked++
				}
			}
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "IAM_PERMISSION_GROUP_UPDATE",
			Details: fmt.Sprintf("group_id=%s name=%s department_id=%s permissions=%s revoked_sessions=%d",
				updated.GroupID, updated.Name, updated.DepartmentID, strings.Join(updated.Permissions, ","), revoked),
		})
		writeJSON(w, http.StatusOK, updated)
	case http.MethodDelete:
		if _, err := a.store.GetPermissionGroup(r.Context(), tenant, groupID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "permission group not found"})
				return
			}
			writeError(w, err)
			return
		}
		assigned, err := a.store.CountLocalUsersWithPermissionGroup(r.Context(), tenant, groupID)
		if err != nil {
			writeError(w, err)
			return
		}
		assignedTokens, err := a.store.CountAPITokensWithPermissionGroup(r.Context(), tenant, groupID)
		if err != nil {
			writeError(w, err)
			return
		}
		if assigned > 0 || assignedTokens > 0 {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "permission group is assigned to users or API tokens"})
			return
		}
		deleted, err := a.store.DeletePermissionGroup(r.Context(), tenant, groupID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "permission group not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "IAM_PERMISSION_GROUP_DELETE",
			Details: fmt.Sprintf("group_id=%s", groupID),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "group_id": groupID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// revokeUserSessions advances a user's shared session-revocation cutoff so a
// permission change takes effect for existing JWTs across replicas.
func (a *API) revokeUserSessions(ctx context.Context, user *store.LocalUser) bool {
	if user == nil || user.Username == "" {
		return false
	}
	updated, err := a.store.SetCredentialOverride(ctx, user.Username, []byte(user.PasswordHash))
	if err != nil {
		return false
	}
	if updated.IsZero() {
		updated = time.Now()
	}
	if a.revoked != nil {
		a.revoked.set(user.Username, revocationCutoff(updated))
	}
	return true
}
