package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/store"
)

// SCIM 2.0 provisioning endpoints (RFC 7643/7644) under /scim/v2.
//
// SCIM clients authenticate with a tenant-scoped admin bearer credential:
// either an admin JWT session or an admin-scoped API token (jn_...). Every
// query is scoped to the caller's tenant. SCIM Users map to local users
// (password optional: accounts created without one use the OIDC-only "!sso"
// placeholder and sign in through SSO). Fixed SCIM Groups mirror the three
// Janus roles: "admin" > "operator" > "viewer" (viewer is the default role;
// membership changes in the admin/operator groups update the user's role,
// with last-active-admin protection).

const (
	scimContentType   = "application/scim+json"
	scimUserSchema    = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema   = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimErrorSchema   = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimPatchSchema   = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimSPConfig      = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	scimResourceType  = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	scimMaxPageSize   = 200
	scimDefaultPage   = 100
	scimMaxBodyBytes  = 1 << 20
	scimPlaceholderPW = "!sso"
)

type scimEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type scimName struct {
	Formatted string `json:"formatted,omitempty"`
}

type scimMeta struct {
	ResourceType string `json:"resourceType,omitempty"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
}

type scimUser struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id"`
	ExternalID  string      `json:"externalId,omitempty"`
	UserName    string      `json:"userName"`
	DisplayName string      `json:"displayName,omitempty"`
	Name        *scimName   `json:"name,omitempty"`
	Active      bool        `json:"active"`
	Emails      []scimEmail `json:"emails,omitempty"`
	Meta        scimMeta    `json:"meta"`
}

type scimMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Ref     string `json:"$ref,omitempty"`
	Type    string `json:"type,omitempty"`
}

type scimGroup struct {
	Schemas     []string            `json:"schemas"`
	ID          string              `json:"id"`
	DisplayName string              `json:"displayName"`
	Members     []scimMember        `json:"members"`
	Extension   *scimGroupExtension `json:"urn:janus:params:scim:schemas:extension:janus:2.0:Group,omitempty"`
	Meta        scimMeta            `json:"meta"`
}

type scimListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    any      `json:"Resources"`
}

type scimPatchOp struct {
	OP    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

type scimPatchRequest struct {
	Schemas    []string      `json:"schemas"`
	Operations []scimPatchOp `json:"operations"`
}

type scimUserInput struct {
	Schemas     []string    `json:"schemas"`
	UserName    string      `json:"userName"`
	ExternalID  string      `json:"externalId"`
	DisplayName string      `json:"displayName"`
	Name        *scimName   `json:"name"`
	Active      *bool       `json:"active"`
	Emails      []scimEmail `json:"emails"`
	Password    string      `json:"password"`
}

func writeSCIM(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", scimContentType)
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	body := map[string]any{
		"schemas": []string{scimErrorSchema},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	}
	if scimType != "" {
		body["scimType"] = scimType
	}
	writeSCIM(w, status, body)
}

func scimBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost"
	}
	return scheme + "://" + host + "/scim/v2"
}

func (a *API) scimDispatch(w http.ResponseWriter, r *http.Request) {
	if !a.tenantFeatureEnabled(r.Context(), "scim_provisioning") {
		writeSCIMError(w, http.StatusForbidden, "", "SCIM provisioning is disabled for this tenant")
		return
	}
	base := scimBaseURL(r)
	const usersPath = "/scim/v2/Users"
	const groupsPath = "/scim/v2/Groups"
	p := r.URL.Path
	switch {
	case p == "/scim/v2/ServiceProviderConfig":
		if r.Method != http.MethodGet {
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
			return
		}
		a.scimServiceProviderConfig(w, r, base)
	case p == "/scim/v2/ResourceTypes" || p == "/scim/v2/Schemas":
		if r.Method != http.MethodGet {
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
			return
		}
		a.scimResourceTypes(w, r, base, p)
	case p == usersPath:
		switch r.Method {
		case http.MethodGet:
			a.scimListUsers(w, r, base)
		case http.MethodPost:
			a.scimCreateUser(w, r, base)
		default:
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
		}
	case strings.HasPrefix(p, usersPath+"/"):
		id, err := url.PathUnescape(strings.TrimPrefix(p, usersPath+"/"))
		if err != nil || id == "" || strings.Contains(id, "/") {
			writeSCIMError(w, http.StatusNotFound, "", "user not found")
			return
		}
		a.scimUserItem(w, r, base, id)
	case p == groupsPath:
		switch r.Method {
		case http.MethodGet:
			a.scimListGroups(w, r, base)
		case http.MethodPost:
			a.scimCreateGroup(w, r, base)
		default:
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
		}
	case p == "/scim/v2/Bulk":
		if r.Method != http.MethodPost {
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
			return
		}
		a.scimBulk(w, r, base)
	case strings.HasPrefix(p, groupsPath+"/"):
		id, err := url.PathUnescape(strings.TrimPrefix(p, groupsPath+"/"))
		if err != nil || id == "" || strings.Contains(id, "/") {
			writeSCIMError(w, http.StatusNotFound, "", "group not found")
			return
		}
		a.scimGroupItem(w, r, base, id)
	default:
		writeSCIMError(w, http.StatusNotFound, "", "SCIM endpoint not found")
	}
}

func (a *API) scimServiceProviderConfig(w http.ResponseWriter, _ *http.Request, base string) {
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas":        []string{scimSPConfig},
		"patch":          map[string]any{"supported": true},
		"bulk":           map[string]any{"supported": true, "maxOperations": scimBulkMaxOps, "maxPayloadSize": scimBulkMaxPayloadBytes},
		"filter":         map[string]any{"supported": true, "maxResults": scimMaxPageSize},
		"changePassword": map[string]any{"supported": true},
		"sort":           map[string]any{"supported": false},
		"etag":           map[string]any{"supported": false},
		"authenticationSchemes": []map[string]any{{
			"type":        "oauthbearertoken",
			"name":        "OAuth Bearer Token",
			"description": "Tenant-scoped admin Bearer API token (jn_...) or admin session JWT",
		}},
		"meta": scimMeta{ResourceType: "ServiceProviderConfig", Location: base + "/ServiceProviderConfig"},
	})
}

func (a *API) scimResourceTypes(w http.ResponseWriter, _ *http.Request, base, path string) {
	if path == "/scim/v2/Schemas" {
		writeSCIM(w, http.StatusOK, scimListResponse{
			Schemas:      []string{scimListSchema},
			TotalResults: 2,
			StartIndex:   1,
			ItemsPerPage: 2,
			Resources: []map[string]any{
				{"id": scimUserSchema, "name": "User", "description": "Janus local user (role assigned via fixed SCIM groups; permissions via custom groups)", "meta": scimMeta{ResourceType: "Schema", Location: base + "/Schemas/" + scimUserSchema}},
				{"id": scimGroupSchema, "name": "Group", "description": "Fixed Janus role groups (admin, operator, viewer) and custom tenant permission groups", "meta": scimMeta{ResourceType: "Schema", Location: base + "/Schemas/" + scimGroupSchema}},
			},
		})
		return
	}
	writeSCIM(w, http.StatusOK, scimListResponse{
		Schemas:      []string{scimListSchema},
		TotalResults: 2,
		StartIndex:   1,
		ItemsPerPage: 2,
		Resources: []map[string]any{
			{"schemas": []string{scimResourceType}, "id": "User", "name": "User", "endpoint": "/Users", "schema": scimUserSchema, "meta": scimMeta{ResourceType: "ResourceType", Location: base + "/ResourceTypes/User"}},
			{"schemas": []string{scimResourceType}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroupSchema, "meta": scimMeta{ResourceType: "ResourceType", Location: base + "/ResourceTypes/Group"}},
		},
	})
}

func scimParsePagination(r *http.Request) (int, int, string) {
	start, count := 1, scimDefaultPage
	if raw := strings.TrimSpace(r.URL.Query().Get("startIndex")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 {
			return 0, 0, "startIndex must be a positive integer"
		}
		start = v
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("count")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 || v > scimMaxPageSize {
			return 0, 0, fmt.Sprintf("count must be between 0 and %d", scimMaxPageSize)
		}
		count = v
	}
	return start, count, ""
}

func scimPageRange(total, start, count int) (int, int) {
	lo := start - 1
	if lo > total {
		lo = total
	}
	hi := lo + count
	if hi > total {
		hi = total
	}
	return lo, hi
}

// scimParseFilter supports simple RFC 7644 "attribute eq value" filters (the
// form IdPs use for provisioning lookups). Compound/other operators are
// rejected with an invalidFilter SCIM error.
func scimParseFilter(raw string) (string, string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", ""
	}
	lower := strings.ToLower(raw)
	idx := strings.Index(lower, " eq ")
	if idx < 0 {
		return "", "", "only 'eq' filters are supported"
	}
	attr := strings.ToLower(strings.TrimSpace(raw[:idx]))
	rest := strings.TrimSpace(raw[idx+4:])
	if attr == "" || rest == "" {
		return "", "", "malformed filter"
	}
	var value string
	if rest[0] == '"' {
		if len(rest) < 2 || rest[len(rest)-1] != '"' {
			return "", "", "malformed quoted filter value"
		}
		value = rest[1 : len(rest)-1]
	} else {
		if strings.ContainsAny(rest, " \t\r\n") {
			return "", "", "compound filters are not supported"
		}
		value = rest
	}
	return attr, value, ""
}

func scimNormalizeUsername(raw string) (string, bool) {
	u := strings.TrimSpace(raw)
	if u == "" || len(u) > 128 {
		return "", false
	}
	for _, r := range u {
		if r <= 0x20 || r == 0x7f || r == '/' {
			return "", false
		}
	}
	return u, true
}

func scimNormalizeEmail(raw string) (string, bool) {
	e := strings.TrimSpace(raw)
	if e == "" {
		return "", true
	}
	if len(e) > 254 || !strings.Contains(e, "@") || strings.ContainsAny(e, " \t\r\n") {
		return "", false
	}
	return e, true
}

func scimEmailFromInput(emails []scimEmail) string {
	for _, e := range emails {
		if e.Primary && strings.TrimSpace(e.Value) != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	for _, e := range emails {
		if strings.TrimSpace(e.Value) != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	return ""
}

func scimActiveFromStatus(status string) bool { return status == "active" }

func scimStatusFromActive(active bool) string {
	if active {
		return "active"
	}
	return "disabled"
}

func scimUserFrom(u store.LocalUser, prof store.SCIMProfile, base string) scimUser {
	su := scimUser{
		Schemas:     []string{scimUserSchema},
		ID:          u.UserID,
		ExternalID:  prof.ExternalID,
		UserName:    u.Username,
		DisplayName: u.Username,
		Name:        &scimName{Formatted: u.Username},
		Active:      scimActiveFromStatus(u.Status),
		Meta: scimMeta{
			ResourceType: "User",
			Created:      u.CreatedAt.UTC().Format(time.RFC3339),
			LastModified: u.UpdatedAt.UTC().Format(time.RFC3339),
			Location:     base + "/Users/" + url.PathEscape(u.UserID),
		},
	}
	if prof.Email != "" {
		su.Emails = []scimEmail{{Value: prof.Email, Type: "work", Primary: true}}
	}
	return su
}

func (a *API) scimLoadProfile(ctx context.Context, username string) (store.SCIMProfile, error) {
	prof, err := a.store.GetSCIMProfile(ctx, username)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.SCIMProfile{Username: username}, nil
	}
	if err != nil {
		return store.SCIMProfile{}, err
	}
	if prof == nil {
		return store.SCIMProfile{Username: username}, nil
	}
	return *prof, nil
}

func scimFindUser(users []store.LocalUser, id string) *store.LocalUser {
	for i := range users {
		if users[i].UserID == id {
			return &users[i]
		}
	}
	for i := range users {
		if users[i].Username == id {
			return &users[i]
		}
	}
	return nil
}

func scimActiveAdmins(users []store.LocalUser, exclude string) int {
	n := 0
	for _, u := range users {
		if u.Role == "admin" && u.Status == "active" && u.Username != exclude {
			n++
		}
	}
	return n
}

func scimMatchUserFilter(su scimUser, attr, value string) bool {
	switch strings.ToLower(attr) {
	case "username":
		return strings.EqualFold(su.UserName, value)
	case "externalid":
		return strings.EqualFold(su.ExternalID, value)
	case "displayname":
		return strings.EqualFold(su.DisplayName, value)
	case "id":
		return su.ID == value || strings.EqualFold(su.ID, value)
	case "active":
		v, err := strconv.ParseBool(strings.ToLower(value))
		return err == nil && su.Active == v
	case "emails.value":
		for _, e := range su.Emails {
			if strings.EqualFold(e.Value, value) {
				return true
			}
		}
		return false
	}
	return false
}

func scimValidUserFilterAttr(attr string) bool {
	switch strings.ToLower(attr) {
	case "username", "externalid", "displayname", "id", "active", "emails.value":
		return true
	}
	return false
}

func (a *API) scimListUsers(w http.ResponseWriter, r *http.Request, base string) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	start, count, msg := scimParsePagination(r)
	if msg != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", msg)
		return
	}
	attr, value, fmsg := scimParseFilter(r.URL.Query().Get("filter"))
	if fmsg != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", fmsg)
		return
	}
	if attr != "" && !scimValidUserFilterAttr(attr) {
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", "unsupported filter attribute")
		return
	}
	users, err := a.store.ListLocalUsers(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to list users")
		return
	}
	profiles, err := a.store.ListSCIMProfilesForTenant(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to list user profiles")
		return
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	all := make([]scimUser, 0, len(users))
	for _, u := range users {
		prof := profiles[u.Username]
		if prof.Username == "" {
			prof.Username = u.Username
		}
		su := scimUserFrom(u, prof, base)
		if attr != "" && !scimMatchUserFilter(su, attr, value) {
			continue
		}
		all = append(all, su)
	}
	lo, hi := scimPageRange(len(all), start, count)
	page := append([]scimUser(nil), all[lo:hi]...)
	writeSCIM(w, http.StatusOK, scimListResponse{
		Schemas:      []string{scimListSchema},
		TotalResults: len(all),
		StartIndex:   start,
		ItemsPerPage: len(page),
		Resources:    page,
	})
}

func (a *API) scimCreateUser(w http.ResponseWriter, r *http.Request, base string) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	var in scimUserInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes)).Decode(&in); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
		return
	}
	username, ok := scimNormalizeUsername(in.UserName)
	if !ok {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName is required (1-128 chars, no spaces or '/')")
		return
	}
	email, ok := scimNormalizeEmail(scimEmailFromInput(in.Emails))
	if !ok {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "email address is invalid")
		return
	}
	externalID := strings.TrimSpace(in.ExternalID)
	if len(externalID) > 255 {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "externalId must be at most 255 characters")
		return
	}
	if existing, err := a.store.GetLocalUser(ctx, username); err == nil && existing != nil {
		writeSCIMError(w, http.StatusConflict, "uniqueness", "userName already exists")
		return
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to check existing users")
		return
	}
	if settings, err := a.store.GetTenantSettings(ctx, tenant); err == nil && settings != nil && settings.MaxLocalUsers > 0 {
		if n, err := a.store.CountLocalUsersForTenant(ctx, tenant); err == nil && n >= settings.MaxLocalUsers {
			writeSCIMError(w, http.StatusConflict, "tooMany", "tenant local-user quota reached")
			return
		}
	}
	active := true
	if in.Active != nil {
		active = *in.Active
	}
	hash := scimPlaceholderPW
	if in.Password != "" {
		if len(in.Password) < minPasswordLength {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", fmt.Sprintf("password must be at least %d characters", minPasswordLength))
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "failed to hash password")
			return
		}
		hash = string(h)
	}
	user := &store.LocalUser{
		Username:     username,
		PasswordHash: hash,
		Role:         "viewer",
		TenantID:     tenant,
		Status:       scimStatusFromActive(active),
	}
	if err := a.store.UpsertLocalUser(ctx, user); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to create user")
		return
	}
	prof := store.SCIMProfile{Username: username, ExternalID: externalID, Email: email}
	if err := a.store.UpsertSCIMProfile(ctx, &prof); err != nil {
		_ = a.store.DeleteLocalUser(ctx, username)
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to store user profile")
		return
	}
	if in.Password != "" {
		a.scimPasswordChanged(ctx, username, hash, user.UpdatedAt)
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "SCIM_USER_CREATE",
		Details:  "user=" + username + " role=viewer tenant=" + tenant + " status=" + user.Status + " active=" + strconv.FormatBool(active),
	})
	w.Header().Set("Location", base+"/Users/"+url.PathEscape(user.UserID))
	writeSCIM(w, http.StatusCreated, scimUserFrom(*user, prof, base))
}

func (a *API) scimPasswordChanged(ctx context.Context, username, hash string, userUpdated time.Time) {
	updated, err := a.store.SetCredentialOverride(ctx, username, []byte(hash))
	if err != nil || updated.IsZero() {
		updated = userUpdated
	}
	if updated.IsZero() {
		updated = time.Now()
	}
	if a.revoked != nil {
		a.revoked.set(username, revocationCutoff(updated))
	}
}

func (a *API) scimUserItem(w http.ResponseWriter, r *http.Request, base, id string) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	users, err := a.store.ListLocalUsers(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to load users")
		return
	}
	target := scimFindUser(users, id)
	if target == nil {
		writeSCIMError(w, http.StatusNotFound, "", "user not found")
		return
	}
	prof, err := a.scimLoadProfile(ctx, target.Username)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to load user profile")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeSCIM(w, http.StatusOK, scimUserFrom(*target, prof, base))
	case http.MethodPut:
		a.scimReplaceUser(w, r, base, target, users, prof)
	case http.MethodPatch:
		a.scimPatchUser(w, r, base, target, users, prof)
	case http.MethodDelete:
		a.scimDeleteUser(w, r, target, users)
	default:
		writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
	}
}

func (a *API) scimReplaceUser(w http.ResponseWriter, r *http.Request, base string, target *store.LocalUser, users []store.LocalUser, prof store.SCIMProfile) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	var in scimUserInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes)).Decode(&in); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
		return
	}
	if strings.TrimSpace(in.UserName) != "" && strings.TrimSpace(in.UserName) != target.Username {
		writeSCIMError(w, http.StatusBadRequest, "mutability", "userName is immutable")
		return
	}
	email, ok := scimNormalizeEmail(scimEmailFromInput(in.Emails))
	if !ok {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "email address is invalid")
		return
	}
	externalID := strings.TrimSpace(in.ExternalID)
	if len(externalID) > 255 {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "externalId must be at most 255 characters")
		return
	}
	active := scimActiveFromStatus(target.Status)
	if in.Active != nil {
		active = *in.Active
	}
	newStatus := scimStatusFromActive(active)
	if target.Role == "admin" && target.Status == "active" && newStatus != "active" {
		if scimActiveAdmins(users, target.Username) == 0 {
			writeSCIMError(w, http.StatusConflict, "mutability", "cannot deactivate the last active admin for this tenant")
			return
		}
	}
	newHash := target.PasswordHash
	passwordChanged := false
	if in.Password != "" {
		if len(in.Password) < minPasswordLength {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", fmt.Sprintf("password must be at least %d characters", minPasswordLength))
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "failed to hash password")
			return
		}
		newHash = string(h)
		passwordChanged = true
	}
	updated := *target
	updated.Status = newStatus
	updated.PasswordHash = newHash
	if err := a.store.UpsertLocalUser(ctx, &updated); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to update user")
		return
	}
	prof.Username = updated.Username
	prof.ExternalID = externalID
	prof.Email = email
	if err := a.store.UpsertSCIMProfile(ctx, &prof); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to store user profile")
		return
	}
	if passwordChanged {
		a.scimPasswordChanged(ctx, updated.Username, newHash, updated.UpdatedAt)
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "SCIM_USER_UPDATE",
		Details:  "user=" + updated.Username + " tenant=" + tenant + " status=" + updated.Status + " active=" + strconv.FormatBool(active),
	})
	writeSCIM(w, http.StatusOK, scimUserFrom(updated, prof, base))
}

func scimPatchRawString(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, true
	}
	var obj struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil && obj.Value != "" {
		return obj.Value, true
	}
	return "", false
}

func scimPatchRawBool(raw json.RawMessage) (bool, bool) {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		v, err := strconv.ParseBool(strings.ToLower(s))
		if err == nil {
			return v, true
		}
	}
	return false, false
}

func (a *API) scimPatchUser(w http.ResponseWriter, r *http.Request, base string, target *store.LocalUser, users []store.LocalUser, prof store.SCIMProfile) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	var req scimPatchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes)).Decode(&req); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
		return
	}
	active := scimActiveFromStatus(target.Status)
	externalID := prof.ExternalID
	email := prof.Email
	newHash := target.PasswordHash
	passwordChanged := false
	// applyOne applies a single attribute update. It returns a SCIM error
	// detail/type pair when invalid.
	applyOne := func(attr, op string, raw json.RawMessage) (string, string) {
		attr = strings.ToLower(strings.TrimSpace(attr))
		baseAttr := attr
		if idx := strings.IndexByte(baseAttr, '['); idx >= 0 {
			baseAttr = baseAttr[:idx]
		}
		if idx := strings.IndexByte(baseAttr, '.'); idx >= 0 {
			baseAttr = baseAttr[:idx]
		}
		switch baseAttr {
		case "username":
			if s, ok := scimPatchRawString(raw); ok && strings.TrimSpace(s) == target.Username {
				return "", ""
			}
			return "mutability", "userName is immutable"
		case "active":
			if op == "remove" {
				return "invalidValue", "active cannot be removed"
			}
			b, ok := scimPatchRawBool(raw)
			if !ok {
				return "invalidValue", "active must be a boolean"
			}
			active = b
		case "externalid":
			if op == "remove" {
				externalID = ""
				return "", ""
			}
			s, ok := scimPatchRawString(raw)
			if !ok || len(strings.TrimSpace(s)) > 255 {
				return "invalidValue", "externalId must be a string of at most 255 characters"
			}
			externalID = strings.TrimSpace(s)
		case "emails":
			if op == "remove" {
				email = ""
				return "", ""
			}
			var arr []scimEmail
			if err := json.Unmarshal(raw, &arr); err != nil {
				var one scimEmail
				if err2 := json.Unmarshal(raw, &one); err2 != nil {
					if s, ok := scimPatchRawString(raw); ok {
						one = scimEmail{Value: s, Primary: true}
					} else {
						return "invalidValue", "emails value must be an email object or array"
					}
				}
				arr = []scimEmail{one}
			}
			e, ok := scimNormalizeEmail(scimEmailFromInput(arr))
			if !ok {
				return "invalidValue", "email address is invalid"
			}
			email = e
		case "displayname", "name":
			// Display name and formatted name are derived from userName.
			return "", ""
		case "password":
			s, ok := scimPatchRawString(raw)
			if !ok || len(s) < minPasswordLength {
				return "invalidValue", fmt.Sprintf("password must be at least %d characters", minPasswordLength)
			}
			h, err := bcrypt.GenerateFromPassword([]byte(s), bcrypt.DefaultCost)
			if err != nil {
				return "", "failed to hash password"
			}
			newHash = string(h)
			passwordChanged = true
		case "":
			return "invalidPath", "path or value is required"
		default:
			return "invalidPath", "unsupported patch path: " + attr
		}
		return "", ""
	}
	applyValueObject := func(op string, raw json.RawMessage) (string, string) {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return "invalidSyntax", "value must be an object when path is omitted"
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if etype, msg := applyOne(k, op, obj[k]); msg != "" {
				return etype, msg
			}
		}
		return "", ""
	}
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
			if etype, msg := applyValueObject(opName, op.Value); msg != "" {
				writeSCIMError(w, http.StatusBadRequest, etype, msg)
				return
			}
			continue
		}
		if etype, msg := applyOne(path, opName, op.Value); msg != "" {
			writeSCIMError(w, http.StatusBadRequest, etype, msg)
			return
		}
	}
	newStatus := scimStatusFromActive(active)
	if target.Role == "admin" && target.Status == "active" && newStatus != "active" {
		if scimActiveAdmins(users, target.Username) == 0 {
			writeSCIMError(w, http.StatusConflict, "mutability", "cannot deactivate the last active admin for this tenant")
			return
		}
	}
	updated := *target
	updated.Status = newStatus
	updated.PasswordHash = newHash
	if err := a.store.UpsertLocalUser(ctx, &updated); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to update user")
		return
	}
	prof.Username = updated.Username
	prof.ExternalID = externalID
	prof.Email = email
	if err := a.store.UpsertSCIMProfile(ctx, &prof); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to store user profile")
		return
	}
	if passwordChanged {
		a.scimPasswordChanged(ctx, updated.Username, newHash, updated.UpdatedAt)
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "SCIM_USER_UPDATE",
		Details:  "user=" + updated.Username + " tenant=" + tenant + " status=" + updated.Status + " active=" + strconv.FormatBool(active),
	})
	writeSCIM(w, http.StatusOK, scimUserFrom(updated, prof, base))
}

func (a *API) scimDeleteUser(w http.ResponseWriter, r *http.Request, target *store.LocalUser, users []store.LocalUser) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	if actor == target.Username {
		writeSCIMError(w, http.StatusConflict, "mutability", "cannot delete the currently signed-in account")
		return
	}
	if target.Role == "admin" && target.Status == "active" && scimActiveAdmins(users, target.Username) == 0 {
		writeSCIMError(w, http.StatusConflict, "mutability", "cannot delete the last active admin for this tenant")
		return
	}
	if err := a.store.DeleteLocalUser(ctx, target.Username); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to delete user")
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "SCIM_USER_DELETE",
		Details:  "user=" + target.Username + " tenant=" + tenant,
	})
	writeSCIM(w, http.StatusNoContent, nil)
}

// ---- Fixed role groups ----------------------------------------------------

func scimRoleRank(role string) int {
	switch role {
	case "admin":
		return 2
	case "operator":
		return 1
	default:
		return 0
	}
}

func scimGroupFromRole(role string, users []store.LocalUser, base string) scimGroup {
	g := scimGroup{
		Schemas:     []string{scimGroupSchema},
		ID:          role,
		DisplayName: role,
		Members:     []scimMember{},
		Meta: scimMeta{
			ResourceType: "Group",
			Location:     base + "/Groups/" + url.PathEscape(role),
			LastModified: time.Now().UTC().Format(time.RFC3339),
		},
	}
	for _, u := range users {
		if u.Role != role {
			continue
		}
		g.Members = append(g.Members, scimMember{
			Value:   u.UserID,
			Display: u.Username,
			Ref:     base + "/Users/" + url.PathEscape(u.UserID),
			Type:    "User",
		})
	}
	sort.Slice(g.Members, func(i, j int) bool { return g.Members[i].Display < g.Members[j].Display })
	return g
}

func scimValidGroupFilterAttr(attr string) bool {
	return strings.EqualFold(attr, "displayName") || strings.EqualFold(attr, "id")
}

func (a *API) scimListGroups(w http.ResponseWriter, r *http.Request, base string) {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	start, count, msg := scimParsePagination(r)
	if msg != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", msg)
		return
	}
	attr, value, fmsg := scimParseFilter(r.URL.Query().Get("filter"))
	if fmsg != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", fmsg)
		return
	}
	if attr != "" && !scimValidGroupFilterAttr(attr) {
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", "unsupported filter attribute")
		return
	}
	users, err := a.store.ListLocalUsers(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to load groups")
		return
	}
	matchGroup := func(id, name string) bool {
		if attr == "" {
			return true
		}
		if strings.EqualFold(attr, "id") {
			return strings.EqualFold(id, value)
		}
		return strings.EqualFold(name, value)
	}
	roles := []string{"admin", "operator", "viewer"}
	all := make([]scimGroup, 0, len(roles))
	for _, role := range roles {
		if !matchGroup(role, role) {
			continue
		}
		all = append(all, scimGroupFromRole(role, users, base))
	}
	customGroups, err := a.store.ListPermissionGroups(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to load custom groups")
		return
	}
	for _, group := range customGroups {
		if !matchGroup(group.GroupID, group.Name) {
			continue
		}
		all = append(all, scimGroupFromPermissionGroup(group, users, base))
	}
	lo, hi := scimPageRange(len(all), start, count)
	page := append([]scimGroup(nil), all[lo:hi]...)
	writeSCIM(w, http.StatusOK, scimListResponse{
		Schemas:      []string{scimListSchema},
		TotalResults: len(all),
		StartIndex:   start,
		ItemsPerPage: len(page),
		Resources:    page,
	})
}

func scimFindMember(users []store.LocalUser, value string) *store.LocalUser {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	for i := range users {
		if users[i].UserID == value {
			return &users[i]
		}
	}
	for i := range users {
		if strings.EqualFold(users[i].Username, value) {
			return &users[i]
		}
	}
	return nil
}

func scimParseMembers(raw json.RawMessage) ([]scimMember, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}
	var list []scimMember
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, true
	}
	var one scimMember
	if err := json.Unmarshal(raw, &one); err == nil && one.Value != "" {
		return []scimMember{one}, true
	}
	return nil, false
}

func scimPathMemberValue(path string) string {
	// Supports remove path forms like members[value eq "user-id"].
	if q1 := strings.IndexByte(path, '"'); q1 >= 0 {
		if q2 := strings.IndexByte(path[q1+1:], '"'); q2 >= 0 {
			return path[q1+1 : q1+1+q2]
		}
	}
	if q1 := strings.IndexByte(path, '\''); q1 >= 0 {
		if q2 := strings.IndexByte(path[q1+1:], '\''); q2 >= 0 {
			return path[q1+1 : q1+1+q2]
		}
	}
	return ""
}

// scimApplyGroupOps computes role changes for the fixed role group. It
// returns a SCIM (type, detail) error or updates proposed[username]=role.
func scimApplyGroupOp(users []store.LocalUser, role, opName string, members []scimMember, proposed map[string]string) (string, string) {
	effective := func(u store.LocalUser) string {
		if r, ok := proposed[u.Username]; ok {
			return r
		}
		return u.Role
	}
	switch opName {
	case "add":
		for _, m := range members {
			u := scimFindMember(users, m.Value)
			if u == nil {
				return "invalidValue", "member not found: " + m.Value
			}
			if role == "viewer" {
				continue // every user has at least viewer access
			}
			if scimRoleRank(effective(*u)) < scimRoleRank(role) {
				proposed[u.Username] = role
			}
		}
	case "remove":
		for _, m := range members {
			u := scimFindMember(users, m.Value)
			if u == nil {
				return "invalidValue", "member not found: " + m.Value
			}
			if role == "viewer" {
				continue // cannot remove the viewer floor
			}
			if effective(*u) == role {
				proposed[u.Username] = "viewer"
			}
		}
	case "replace":
		wanted := map[string]bool{}
		for _, m := range members {
			u := scimFindMember(users, m.Value)
			if u == nil {
				return "invalidValue", "member not found: " + m.Value
			}
			wanted[u.Username] = true
		}
		if role == "viewer" {
			return "", "" // viewer membership is implicit for every user
		}
		for _, u := range users {
			cur := effective(u)
			if wanted[u.Username] {
				if scimRoleRank(cur) <= scimRoleRank(role) {
					proposed[u.Username] = role
				}
			} else if cur == role {
				proposed[u.Username] = "viewer"
			}
		}
	default:
		return "invalidSyntax", "unsupported group operation"
	}
	return "", ""
}

func (a *API) scimPersistRoleChanges(w http.ResponseWriter, r *http.Request, role string, users []store.LocalUser, proposed map[string]string, action string) bool {
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	actor := auditActor(r)
	// Last-active-admin protection across the proposed role map.
	admins := 0
	for _, u := range users {
		eff := u.Role
		if nr, ok := proposed[u.Username]; ok {
			eff = nr
		}
		if eff == "admin" && u.Status == "active" {
			admins++
		}
	}
	if admins == 0 {
		writeSCIMError(w, http.StatusConflict, "mutability", "cannot remove the last active admin for this tenant")
		return false
	}
	changedNames := []string{}
	for _, u := range users {
		nr, ok := proposed[u.Username]
		if !ok || nr == u.Role {
			continue
		}
		updated := u
		updated.Role = nr
		if err := a.store.UpsertLocalUser(ctx, &updated); err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "failed to update user role")
			return false
		}
		changedNames = append(changedNames, u.Username+":"+u.Role+"->"+nr)
	}
	sort.Strings(changedNames)
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   action,
		Details:  "group=" + role + " tenant=" + tenant + " changes=" + strings.Join(changedNames, ","),
	})
	return true
}

func (a *API) scimFixedGroupItem(w http.ResponseWriter, r *http.Request, base, role string) {
	role = strings.ToLower(role)
	if !validIAMRoles[role] {
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	users, err := a.store.ListLocalUsers(ctx, tenant)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "failed to load group")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeSCIM(w, http.StatusOK, scimGroupFromRole(role, users, base))
	case http.MethodPut:
		var in struct {
			Schemas     []string     `json:"schemas"`
			DisplayName string       `json:"displayName"`
			Members     []scimMember `json:"members"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes)).Decode(&in); err != nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
			return
		}
		if in.DisplayName != "" && !strings.EqualFold(in.DisplayName, role) {
			writeSCIMError(w, http.StatusBadRequest, "mutability", "group displayName is immutable")
			return
		}
		proposed := map[string]string{}
		if etype, msg := scimApplyGroupOp(users, role, "replace", in.Members, proposed); msg != "" {
			writeSCIMError(w, http.StatusBadRequest, etype, msg)
			return
		}
		if !a.scimPersistRoleChanges(w, r, role, users, proposed, "SCIM_GROUP_REPLACE") {
			return
		}
		updated, err := a.store.ListLocalUsers(ctx, tenant)
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "failed to reload group")
			return
		}
		writeSCIM(w, http.StatusOK, scimGroupFromRole(role, updated, base))
	case http.MethodPatch:
		var req scimPatchRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes)).Decode(&req); err != nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
			return
		}
		proposed := map[string]string{}
		for _, op := range req.Operations {
			opName := strings.ToLower(strings.TrimSpace(op.OP))
			if opName != "add" && opName != "replace" && opName != "remove" {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "op must be add, replace or remove")
				return
			}
			path := strings.TrimSpace(op.Path)
			if path == "" {
				var obj map[string]json.RawMessage
				if err := json.Unmarshal(op.Value, &obj); err != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "value must be an object when path is omitted")
					return
				}
				rawMembers, ok := obj["members"]
				if !ok {
					writeSCIMError(w, http.StatusBadRequest, "invalidPath", "only group members can be patched")
					return
				}
				members, ok := scimParseMembers(rawMembers)
				if !ok {
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", "members must be an array of member objects")
					return
				}
				if etype, msg := scimApplyGroupOp(users, role, opName, members, proposed); msg != "" {
					writeSCIMError(w, http.StatusBadRequest, etype, msg)
					return
				}
				continue
			}
			lowerPath := strings.ToLower(path)
			if opName == "remove" && strings.HasPrefix(lowerPath, "members[") {
				memberID := scimPathMemberValue(path)
				if memberID == "" {
					writeSCIMError(w, http.StatusBadRequest, "invalidPath", "member value missing from path filter")
					return
				}
				if etype, msg := scimApplyGroupOp(users, role, "remove", []scimMember{{Value: memberID}}, proposed); msg != "" {
					writeSCIMError(w, http.StatusBadRequest, etype, msg)
					return
				}
				continue
			}
			if lowerPath != "members" {
				writeSCIMError(w, http.StatusBadRequest, "invalidPath", "only group members can be patched")
				return
			}
			members, ok := scimParseMembers(op.Value)
			if !ok {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "members must be an array of member objects")
				return
			}
			if etype, msg := scimApplyGroupOp(users, role, opName, members, proposed); msg != "" {
				writeSCIMError(w, http.StatusBadRequest, etype, msg)
				return
			}
		}
		if !a.scimPersistRoleChanges(w, r, role, users, proposed, "SCIM_GROUP_PATCH") {
			return
		}
		updated, err := a.store.ListLocalUsers(ctx, tenant)
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "failed to reload group")
			return
		}
		writeSCIM(w, http.StatusOK, scimGroupFromRole(role, updated, base))
	default:
		writeSCIMError(w, http.StatusMethodNotAllowed, "mutability", "deleting or modifying fixed role groups this way is not supported")
	}
}
