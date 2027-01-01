package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

const scimJanusGroupExtension = "urn:janus:params:scim:schemas:extension:janus:2.0:Group"

// scimGroupExtension carries Janus permission-group attributes on custom SCIM
// Groups. Fixed role groups (admin/operator/viewer) do not use it.
type scimGroupExtension struct {
	Description  string   `json:"description,omitempty"`
	Permissions  []string `json:"permissions"`
	DepartmentID string   `json:"departmentId,omitempty"`
}

type scimGroupInput struct {
	Schemas     []string            `json:"schemas"`
	DisplayName string              `json:"displayName"`
	ExternalID  string              `json:"externalId"`
	Members     []scimMember        `json:"members"`
	Extension   *scimGroupExtension `json:"urn:janus:params:scim:schemas:extension:janus:2.0:Group"`
}

func scimGroupFromPermissionGroup(g store.PermissionGroup, users []store.LocalUser, base string) scimGroup {
	scimG := scimGroup{
		Schemas:     []string{scimGroupSchema, scimJanusGroupExtension},
		ID:          g.GroupID,
		DisplayName: g.Name,
		Members:     []scimMember{},
		Extension: &scimGroupExtension{
			Description:  g.Description,
			Permissions:  append([]string{}, g.Permissions...),
			DepartmentID: g.DepartmentID,
		},
		Meta: scimMeta{
			ResourceType: "Group",
			Location:     base + "/Groups/" + url.PathEscape(g.GroupID),
			LastModified: g.UpdatedAt.UTC().Format(time.RFC3339),
		},
	}
	for _, u := range users {
		if u.PermissionGroupID == nil || *u.PermissionGroupID != g.GroupID {
			continue
		}
		scimG.Members = append(scimG.Members, scimMember{
			Value:   u.UserID,
			Display: u.Username,
			Ref:     base + "/Users/" + url.PathEscape(u.UserID),
			Type:    "User",
		})
	}
	sort.Slice(scimG.Members, func(i, j int) bool { return scimG.Members[i].Display < scimG.Members[j].Display })
	return scimG
}

func normalizeSCIMGroupPermissions(raw []string) ([]string, string) {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range raw {
		permission := strings.TrimSpace(item)
		if permission == "" || seen[permission] {
			continue
		}
		if !validPermissions[permission] {
			return nil, fmt.Sprintf("unknown permission %q", permission)
		}
		seen[permission] = true
		out = append(out, permission)
	}
	sort.Strings(out)
	return out, ""
}

func (a *API) validateSCIMGroupDefinition(r *http.Request, tenant, departmentID string, permissions []string) ([]string, int, string) {
	departmentID = strings.TrimSpace(departmentID)
	if !validRiskText(departmentID, 128, true, false) {
		return nil, http.StatusBadRequest, "departmentId must be at most 128 characters without control characters"
	}
	perms, problem := normalizeSCIMGroupPermissions(permissions)
	if problem != "" {
		return nil, http.StatusBadRequest, problem
	}
	if problem := validateDepartmentScopedPermissions(departmentID, perms); problem != "" {
		return nil, http.StatusBadRequest, problem
	}
	if status, problem := a.validatePermissionGroupDepartment(r, tenant, departmentID); problem != "" {
		return nil, status, problem
	}
	return perms, 0, ""
}

func scimResolveGroupMembers(users []store.LocalUser, members []scimMember) ([]store.LocalUser, string) {
	out := []store.LocalUser{}
	seen := map[string]bool{}
	for _, member := range members {
		u := scimFindMember(users, member.Value)
		if u == nil {
			return nil, "member not found: " + member.Value
		}
		if u.Role == "admin" {
			return nil, "permission groups cannot be assigned to admin users"
		}
		if seen[u.Username] {
			continue
		}
		seen[u.Username] = true
		out = append(out, *u)
	}
	return out, ""
}

func (a *API) scimApplyPermissionGroupMembers(ctx context.Context, groupID string, users []store.LocalUser, wanted map[string]bool) ([]string, error) {
	changed := []string{}
	for _, u := range users {
		current := u.PermissionGroupID != nil && *u.PermissionGroupID == groupID
		want := wanted[u.Username]
		if current == want {
			continue
		}
		updated := u
		if want {
			id := groupID
			updated.PermissionGroupID = &id
		} else {
			updated.PermissionGroupID = nil
		}
		if err := a.store.UpsertLocalUser(ctx, &updated); err != nil {
			return changed, err
		}
		a.revokeUserSessions(ctx, &updated)
		changed = append(changed, u.Username)
	}
	sort.Strings(changed)
	return changed, nil
}

func (a *API) scimRevokeGroupSessions(ctx context.Context, users []store.LocalUser, groupID string) {
	for i := range users {
		if users[i].PermissionGroupID != nil && *users[i].PermissionGroupID == groupID {
			a.revokeUserSessions(ctx, &users[i])
		}
	}
}

func (a *API) scimCreateGroup(w http.ResponseWriter, r *http.Request, base string) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	var in scimGroupInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes)).Decode(&in); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
		return
	}
	name := strings.TrimSpace(in.DisplayName)
	if !validRiskText(name, 64, false, false) {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName must be 1-64 characters without control characters")
		return
	}
	if validIAMRoles[strings.ToLower(name)] {
		writeSCIMError(w, http.StatusConflict, "uniqueness", "displayName conflicts with a fixed role group")
		return
	}
	ext := in.Extension
	if ext == nil {
		ext = &scimGroupExtension{}
	}
	description := strings.TrimSpace(ext.Description)
	if !validRiskText(description, 256, true, false) {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "description must be at most 256 characters without control characters")
		return
	}
	perms, status, problem := a.validateSCIMGroupDefinition(r, tenant, ext.DepartmentID, ext.Permissions)
	if problem != "" {
		writeSCIMError(w, status, "invalidValue", problem)
		return
	}
	users, err := a.store.ListLocalUsers(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to load users")
		return
	}
	wantedUsers, problem := scimResolveGroupMembers(users, in.Members)
	if problem != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", problem)
		return
	}
	wanted := map[string]bool{}
	for _, u := range wantedUsers {
		wanted[u.Username] = true
	}
	group, err := a.store.CreatePermissionGroup(ctx, &store.PermissionGroup{
		TenantID: tenant, Name: name, Description: description,
		DepartmentID: strings.TrimSpace(ext.DepartmentID), Permissions: perms, CreatedBy: actor,
	})
	if err != nil {
		if isUniqueViolation(err) {
			writeSCIMError(w, http.StatusConflict, "uniqueness", "group displayName already exists")
			return
		}
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to create group")
		return
	}
	changed, err := a.scimApplyPermissionGroupMembers(ctx, group.GroupID, users, wanted)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to update group members")
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "SCIM_GROUP_CREATE",
		Details: fmt.Sprintf("group_id=%s name=%s tenant=%s permissions=%s members=%s",
			group.GroupID, group.Name, tenant, strings.Join(group.Permissions, ","), strings.Join(changed, ",")),
	})
	freshUsers, err := a.store.ListLocalUsers(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to reload group")
		return
	}
	w.Header().Set("Location", base+"/Groups/"+url.PathEscape(group.GroupID))
	writeSCIM(w, http.StatusCreated, scimGroupFromPermissionGroup(*group, freshUsers, base))
}

func (a *API) scimGroupItem(w http.ResponseWriter, r *http.Request, base, id string) {
	if role := strings.ToLower(id); validIAMRoles[role] {
		a.scimFixedGroupItem(w, r, base, role)
		return
	}
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	group, err := a.store.GetPermissionGroup(ctx, tenant, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeSCIMError(w, http.StatusNotFound, "", "group not found")
			return
		}
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to load group")
		return
	}
	users, err := a.store.ListLocalUsers(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to load group members")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeSCIM(w, http.StatusOK, scimGroupFromPermissionGroup(*group, users, base))
	case http.MethodPut:
		a.scimPutCustomGroup(w, r, base, group, users)
	case http.MethodPatch:
		a.scimPatchCustomGroup(w, r, base, group, users)
	case http.MethodDelete:
		a.scimDeleteCustomGroup(w, r, group, users)
	default:
		writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
	}
}

func (a *API) scimPutCustomGroup(w http.ResponseWriter, r *http.Request, base string, existing *store.PermissionGroup, users []store.LocalUser) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	var in scimGroupInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes)).Decode(&in); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
		return
	}
	name := strings.TrimSpace(in.DisplayName)
	if name == "" {
		name = existing.Name
	}
	if !validRiskText(name, 64, false, false) {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName must be 1-64 characters without control characters")
		return
	}
	if validIAMRoles[strings.ToLower(name)] {
		writeSCIMError(w, http.StatusConflict, "uniqueness", "displayName conflicts with a fixed role group")
		return
	}
	description := existing.Description
	departmentID := existing.DepartmentID
	permissions := append([]string(nil), existing.Permissions...)
	if in.Extension != nil {
		description = strings.TrimSpace(in.Extension.Description)
		departmentID = strings.TrimSpace(in.Extension.DepartmentID)
		permissions = in.Extension.Permissions
	}
	if !validRiskText(description, 256, true, false) {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "description must be at most 256 characters without control characters")
		return
	}
	perms, status, problem := a.validateSCIMGroupDefinition(r, tenant, departmentID, permissions)
	if problem != "" {
		writeSCIMError(w, status, "invalidValue", problem)
		return
	}
	wantedUsers, problem := scimResolveGroupMembers(users, in.Members)
	if problem != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", problem)
		return
	}
	wanted := map[string]bool{}
	for _, u := range wantedUsers {
		wanted[u.Username] = true
	}
	definitionChanged := name != existing.Name || description != existing.Description ||
		strings.TrimSpace(departmentID) != existing.DepartmentID ||
		strings.Join(perms, ",") != strings.Join(existing.Permissions, ",")
	updated, err := a.store.UpdatePermissionGroup(ctx, &store.PermissionGroup{
		GroupID: existing.GroupID, TenantID: tenant, Name: name,
		Description: description, DepartmentID: strings.TrimSpace(departmentID), Permissions: perms,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeSCIMError(w, http.StatusNotFound, "", "group not found")
			return
		}
		if isUniqueViolation(err) {
			writeSCIMError(w, http.StatusConflict, "uniqueness", "group displayName already exists")
			return
		}
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to update group")
		return
	}
	if definitionChanged {
		a.scimRevokeGroupSessions(ctx, users, existing.GroupID)
	}
	changed, err := a.scimApplyPermissionGroupMembers(ctx, existing.GroupID, users, wanted)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to update group members")
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "SCIM_GROUP_REPLACE",
		Details: fmt.Sprintf("group_id=%s name=%s tenant=%s changes=%s",
			updated.GroupID, updated.Name, tenant, strings.Join(changed, ",")),
	})
	freshUsers, err := a.store.ListLocalUsers(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to reload group")
		return
	}
	writeSCIM(w, http.StatusOK, scimGroupFromPermissionGroup(*updated, freshUsers, base))
}

func (a *API) scimPatchCustomGroup(w http.ResponseWriter, r *http.Request, base string, existing *store.PermissionGroup, users []store.LocalUser) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	var req scimPatchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes)).Decode(&req); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
		return
	}
	name := existing.Name
	description := existing.Description
	departmentID := existing.DepartmentID
	permissions := append([]string(nil), existing.Permissions...)
	wanted := map[string]bool{}
	for _, u := range users {
		if u.PermissionGroupID != nil && *u.PermissionGroupID == existing.GroupID {
			wanted[u.Username] = true
		}
	}
	applyMembers := func(opName string, members []scimMember) (string, string) {
		switch opName {
		case "add":
			resolved, problem := scimResolveGroupMembers(users, members)
			if problem != "" {
				return "invalidValue", problem
			}
			for _, u := range resolved {
				wanted[u.Username] = true
			}
		case "remove":
			for _, member := range members {
				u := scimFindMember(users, member.Value)
				if u == nil {
					return "invalidValue", "member not found: " + member.Value
				}
				delete(wanted, u.Username)
			}
		case "replace":
			resolved, problem := scimResolveGroupMembers(users, members)
			if problem != "" {
				return "invalidValue", problem
			}
			wanted = map[string]bool{}
			for _, u := range resolved {
				wanted[u.Username] = true
			}
		default:
			return "invalidSyntax", "unsupported group operation"
		}
		return "", ""
	}
	setExtensionValue := func(key string, raw json.RawMessage, opName string) (string, string) {
		switch key {
		case "description":
			if opName == "remove" {
				description = ""
				return "", ""
			}
			s, ok := scimPatchRawString(raw)
			if !ok || !validRiskText(s, 256, true, false) {
				return "invalidValue", "description must be at most 256 characters without control characters"
			}
			description = strings.TrimSpace(s)
		case "departmentid", "department_id":
			if opName == "remove" {
				departmentID = ""
				return "", ""
			}
			s, ok := scimPatchRawString(raw)
			if !ok || !validRiskText(s, 128, true, false) {
				return "invalidValue", "departmentId must be at most 128 characters without control characters"
			}
			departmentID = strings.TrimSpace(s)
		case "permissions":
			if opName == "remove" {
				permissions = []string{}
				return "", ""
			}
			var list []string
			if err := json.Unmarshal(raw, &list); err != nil {
				if s, ok := scimPatchRawString(raw); ok {
					list = []string{s}
				} else {
					return "invalidValue", "permissions must be an array of strings"
				}
			}
			permissions = list
		default:
			return "invalidPath", "unsupported group extension attribute"
		}
		return "", ""
	}
	extensionPrefix := strings.ToLower(scimJanusGroupExtension)
	for _, op := range req.Operations {
		opName := strings.ToLower(strings.TrimSpace(op.OP))
		if opName != "add" && opName != "replace" && opName != "remove" {
			writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "op must be add, replace or remove")
			return
		}
		path := strings.TrimSpace(op.Path)
		if path == "" {
			if opName == "remove" {
				writeSCIMError(w, http.StatusBadRequest, "invalidPath", "remove requires a path")
				return
			}
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(op.Value, &obj); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "value must be an object when path is omitted")
				return
			}
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				lowerKey := strings.ToLower(k)
				switch lowerKey {
				case "members":
					members, ok := scimParseMembers(obj[k])
					if !ok {
						writeSCIMError(w, http.StatusBadRequest, "invalidValue", "members must be an array of member objects")
						return
					}
					if etype, msg := applyMembers(opName, members); msg != "" {
						writeSCIMError(w, http.StatusBadRequest, etype, msg)
						return
					}
				case "displayname":
					s, ok := scimPatchRawString(obj[k])
					if !ok {
						writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName must be a string")
						return
					}
					name = strings.TrimSpace(s)
				case extensionPrefix:
					var ext scimGroupExtension
					if err := json.Unmarshal(obj[k], &ext); err != nil {
						writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid group extension value")
						return
					}
					description = strings.TrimSpace(ext.Description)
					departmentID = strings.TrimSpace(ext.DepartmentID)
					permissions = ext.Permissions
				default:
					writeSCIMError(w, http.StatusBadRequest, "invalidPath", "unsupported group attribute: "+k)
					return
				}
			}
			continue
		}
		lowerPath := strings.ToLower(path)
		switch {
		case opName == "remove" && strings.HasPrefix(lowerPath, "members["):
			memberID := scimPathMemberValue(path)
			if memberID == "" {
				writeSCIMError(w, http.StatusBadRequest, "invalidPath", "member value missing from path filter")
				return
			}
			if etype, msg := applyMembers("remove", []scimMember{{Value: memberID}}); msg != "" {
				writeSCIMError(w, http.StatusBadRequest, etype, msg)
				return
			}
		case lowerPath == "members":
			members, ok := scimParseMembers(op.Value)
			if !ok {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "members must be an array of member objects")
				return
			}
			if etype, msg := applyMembers(opName, members); msg != "" {
				writeSCIMError(w, http.StatusBadRequest, etype, msg)
				return
			}
		case lowerPath == "displayname":
			if opName == "remove" {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName cannot be removed")
				return
			}
			s, ok := scimPatchRawString(op.Value)
			if !ok {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName must be a string")
				return
			}
			name = strings.TrimSpace(s)
		case lowerPath == extensionPrefix:
			if opName == "remove" {
				description = ""
				departmentID = ""
				permissions = []string{}
				continue
			}
			var ext scimGroupExtension
			if err := json.Unmarshal(op.Value, &ext); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid group extension value")
				return
			}
			description = strings.TrimSpace(ext.Description)
			departmentID = strings.TrimSpace(ext.DepartmentID)
			permissions = ext.Permissions
		case strings.HasPrefix(lowerPath, extensionPrefix+":"):
			key := strings.TrimPrefix(lowerPath, extensionPrefix+":")
			if etype, msg := setExtensionValue(key, op.Value, opName); msg != "" {
				writeSCIMError(w, http.StatusBadRequest, etype, msg)
				return
			}
		default:
			writeSCIMError(w, http.StatusBadRequest, "invalidPath", "only members, displayName and group extension attributes can be patched")
			return
		}
	}
	if !validRiskText(name, 64, false, false) {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName must be 1-64 characters without control characters")
		return
	}
	if validIAMRoles[strings.ToLower(name)] {
		writeSCIMError(w, http.StatusConflict, "uniqueness", "displayName conflicts with a fixed role group")
		return
	}
	if !validRiskText(description, 256, true, false) {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "description must be at most 256 characters without control characters")
		return
	}
	perms, status, problem := a.validateSCIMGroupDefinition(r, tenant, departmentID, permissions)
	if problem != "" {
		writeSCIMError(w, status, "invalidValue", problem)
		return
	}
	definitionChanged := name != existing.Name || description != existing.Description ||
		strings.TrimSpace(departmentID) != existing.DepartmentID ||
		strings.Join(perms, ",") != strings.Join(existing.Permissions, ",")
	updated, err := a.store.UpdatePermissionGroup(ctx, &store.PermissionGroup{
		GroupID: existing.GroupID, TenantID: tenant, Name: name,
		Description: description, DepartmentID: strings.TrimSpace(departmentID), Permissions: perms,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeSCIMError(w, http.StatusNotFound, "", "group not found")
			return
		}
		if isUniqueViolation(err) {
			writeSCIMError(w, http.StatusConflict, "uniqueness", "group displayName already exists")
			return
		}
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to update group")
		return
	}
	if definitionChanged {
		a.scimRevokeGroupSessions(ctx, users, existing.GroupID)
	}
	changed, err := a.scimApplyPermissionGroupMembers(ctx, existing.GroupID, users, wanted)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to update group members")
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "SCIM_GROUP_PATCH",
		Details: fmt.Sprintf("group_id=%s name=%s tenant=%s changes=%s",
			updated.GroupID, updated.Name, tenant, strings.Join(changed, ",")),
	})
	freshUsers, err := a.store.ListLocalUsers(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to reload group")
		return
	}
	writeSCIM(w, http.StatusOK, scimGroupFromPermissionGroup(*updated, freshUsers, base))
}

func (a *API) scimDeleteCustomGroup(w http.ResponseWriter, r *http.Request, group *store.PermissionGroup, users []store.LocalUser) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	for _, u := range users {
		if u.PermissionGroupID != nil && *u.PermissionGroupID == group.GroupID {
			writeSCIMError(w, http.StatusConflict, "mutability", "group is assigned to users or API tokens")
			return
		}
	}
	tokens, err := a.store.CountAPITokensWithPermissionGroup(ctx, tenant, group.GroupID)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to check API token assignments")
		return
	}
	if tokens > 0 {
		writeSCIMError(w, http.StatusConflict, "mutability", "group is assigned to users or API tokens")
		return
	}
	deleted, err := a.store.DeletePermissionGroup(ctx, tenant, group.GroupID)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to delete group")
		return
	}
	if !deleted {
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "SCIM_GROUP_DELETE",
		Details: fmt.Sprintf("group_id=%s name=%s tenant=%s", group.GroupID, group.Name, tenant),
	})
	writeSCIM(w, http.StatusNoContent, nil)
}
