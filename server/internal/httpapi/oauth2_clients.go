package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

func randomHexToken(bytes int) (string, error) {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func setOAuthNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func oauthTokenError(w http.ResponseWriter, status int, code, description string) {
	setOAuthNoStoreHeaders(w)
	body := map[string]string{"error": code}
	if description != "" {
		body["error_description"] = description
	}
	writeJSON(w, status, body)
}

func oauthInvalidClient(w http.ResponseWriter, description string) {
	w.Header().Set("WWW-Authenticate", `Basic realm="janus"`)
	oauthTokenError(w, http.StatusUnauthorized, "invalid_client", description)
}

// generateOAuthAccessToken mints a short-lived scoped JWT for an OAuth2 client
// with an exact TTL independent of the interactive session JWT_TTL.
func generateOAuthAccessToken(username, role, tenant, groupID, departmentID string, permissions []string, ttl time.Duration, secret []byte) (string, error) {
	headerBytes, err := json.Marshal(JWTHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(headerBytes)
	now := time.Now()
	if tenant == "" {
		tenant = "default"
	}
	payload := JWTPayload{
		Sub:             username,
		Role:            role,
		Tenant:          tenant,
		PermissionGroup: groupID,
		Iat:             now.Unix(),
		Exp:             now.Add(ttl).Unix(),
	}
	if groupID != "" {
		payload.Permissions = append([]string{}, permissions...)
		if departmentID != "" {
			payload.Department = departmentID
		}
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := headerB64 + "." + payloadB64
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// adminOAuthClients handles GET/POST/DELETE /api/admin/oauth-clients.
func (a *API) adminOAuthClients(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	switch r.Method {
	case http.MethodGet:
		clients, err := a.store.ListOAuthClients(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if clients == nil {
			clients = []store.OAuthClient{}
		}
		w.Header().Set("X-Total-Count", intStr(int64(len(clients))))
		writeJSON(w, http.StatusOK, clients)
	case http.MethodPost:
		var req struct {
			Name              string  `json:"name"`
			Role              string  `json:"role"`
			PermissionGroupID *string `json:"permission_group_id"`
			TokenTTLSeconds   int     `json:"token_ttl_seconds"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > 128 || hasControlRune(name) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required (max 128 chars, no control characters)"})
			return
		}
		role := strings.ToLower(strings.TrimSpace(req.Role))
		if role == "" {
			role = "viewer"
		}
		if !validIAMRoles[role] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be viewer, operator or admin"})
			return
		}
		ttl := req.TokenTTLSeconds
		if ttl == 0 {
			ttl = 3600
		}
		if ttl < 60 || ttl > 86400 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token_ttl_seconds must be between 60 and 86400"})
			return
		}
		var permissionGroupID *string
		if req.PermissionGroupID != nil {
			if rawGroup := strings.TrimSpace(*req.PermissionGroupID); rawGroup != "" {
				if role == "admin" {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "permission groups cannot be assigned to admin OAuth clients"})
					return
				}
				group, gErr := a.store.GetPermissionGroup(r.Context(), tenant, rawGroup)
				if gErr != nil {
					if errors.Is(gErr, pgx.ErrNoRows) {
						writeJSON(w, http.StatusBadRequest, map[string]string{"error": "permission_group_id not found in tenant"})
						return
					}
					writeError(w, gErr)
					return
				}
				id := group.GroupID
				permissionGroupID = &id
			}
		}
		existing, err := a.store.ListOAuthClients(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		for _, other := range existing {
			if strings.EqualFold(other.Name, name) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "OAuth client name already exists in tenant"})
				return
			}
		}
		idHex, err := randomHexToken(16)
		if err != nil {
			writeError(w, err)
			return
		}
		secretHex, err := randomHexToken(32)
		if err != nil {
			writeError(w, err)
			return
		}
		clientID := "oc_" + idHex
		clientSecret := "jcs_" + secretHex
		sum := sha256.Sum256([]byte(clientSecret))
		actor, _ := r.Context().Value(UserContextKey).(string)
		client := &store.OAuthClient{
			ClientID: clientID, TenantID: tenant, Name: name,
			SecretPrefix: clientSecret[:12], SecretHash: hex.EncodeToString(sum[:]),
			Role: role, PermissionGroupID: permissionGroupID, TokenTTLSeconds: ttl,
			CreatedBy: actor,
		}
		if err := a.store.CreateOAuthClient(r.Context(), client); err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "OAuth client name already exists in tenant"})
				return
			}
			writeError(w, err)
			return
		}
		groupDetail := "none"
		if permissionGroupID != nil {
			groupDetail = *permissionGroupID
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "IAM_OAUTH_CLIENT_CREATE",
			Details: "client_id=" + client.ClientID + " name=" + client.Name + " role=" + client.Role +
				" tenant=" + tenant + " prefix=" + client.SecretPrefix + " permission_group=" + groupDetail +
				" token_ttl_seconds=" + intStr(int64(client.TokenTTLSeconds)),
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"client_id": client.ClientID, "client_secret": clientSecret, "secret_prefix": client.SecretPrefix,
			"name": client.Name, "role": client.Role, "tenant_id": tenant,
			"permission_group_id": permissionGroupID, "token_ttl_seconds": client.TokenTTLSeconds,
			"note": "store the client secret now; it is shown only once and only its hash is persisted",
		})
	case http.MethodDelete:
		clientID := strings.TrimSpace(r.URL.Query().Get("id"))
		if clientID == "" {
			clientID = strings.TrimSpace(r.URL.Query().Get("client_id"))
		}
		if clientID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id is required"})
			return
		}
		revoked, err := a.store.RevokeOAuthClient(r.Context(), tenant, clientID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !revoked {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "active OAuth client not found"})
			return
		}
		actor, _ := r.Context().Value(UserContextKey).(string)
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "IAM_OAUTH_CLIENT_REVOKE",
			Details: "client_id=" + clientID + " tenant=" + tenant,
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "client_id": clientID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// oauth2Token implements the OAuth 2.0 client_credentials grant at
// POST /api/oauth2/token. Clients authenticate with client_id/client_secret
// form fields, JSON body fields, or HTTP Basic auth, and receive a short-lived
// scoped JWT access token.
func (a *API) oauth2Token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	setOAuthNoStoreHeaders(w)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		oauthTokenError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	params := map[string]string{}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if contentType == "application/json" {
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			oauthTokenError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}
		for key, value := range raw {
			if str, ok := value.(string); ok {
				params[key] = str
			}
		}
	} else if len(body) > 0 {
		values, perr := url.ParseQuery(string(body))
		if perr != nil {
			oauthTokenError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
			return
		}
		for key := range values {
			params[key] = values.Get(key)
		}
	}
	clientID := strings.TrimSpace(params["client_id"])
	clientSecret := params["client_secret"]
	if basicID, basicSecret, ok := r.BasicAuth(); ok && (clientID == "" || clientSecret == "") {
		clientID, clientSecret = basicID, basicSecret
	}
	if clientID == "" || clientSecret == "" {
		oauthInvalidClient(w, "client authentication required")
		return
	}
	if grant := strings.TrimSpace(params["grant_type"]); grant != "client_credentials" {
		oauthTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be client_credentials")
		return
	}
	client, err := a.store.GetOAuthClientByID(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			oauthInvalidClient(w, "invalid client credentials")
			return
		}
		oauthTokenError(w, http.StatusInternalServerError, "server_error", "client lookup failed")
		return
	}
	if client == nil || client.RevokedAt != nil {
		oauthInvalidClient(w, "invalid client credentials")
		return
	}
	sum := sha256.Sum256([]byte(clientSecret))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(client.SecretHash)) != 1 {
		oauthInvalidClient(w, "invalid client credentials")
		return
	}
	if blocked, berr := a.store.TenantBlocked(r.Context(), client.TenantID); berr == nil && blocked {
		oauthTokenError(w, http.StatusBadRequest, "invalid_grant", "tenant is not active")
		return
	}
	groupID := ""
	departmentID := ""
	var permissions []string
	if client.PermissionGroupID != nil && *client.PermissionGroupID != "" {
		group, gerr := a.store.GetPermissionGroup(r.Context(), client.TenantID, *client.PermissionGroupID)
		if gerr != nil || group == nil || group.TenantID != client.TenantID {
			oauthInvalidClient(w, "client permission binding is unavailable")
			return
		}
		groupID = group.GroupID
		departmentID = group.DepartmentID
		permissions = append([]string{}, group.Permissions...)
	}
	grantedScope := ""
	requestedScope := strings.Fields(params["scope"])
	if len(requestedScope) > 0 {
		if groupID == "" {
			oauthTokenError(w, http.StatusBadRequest, "invalid_scope", "scope is only supported for permission-group-bound clients")
			return
		}
		allowed := make(map[string]bool, len(permissions))
		for _, permission := range permissions {
			allowed[permission] = true
		}
		selected := make([]string, 0, len(requestedScope))
		seen := map[string]bool{}
		for _, scope := range requestedScope {
			if !allowed[scope] {
				oauthTokenError(w, http.StatusBadRequest, "invalid_scope", "requested scope is not granted to this client")
				return
			}
			if !seen[scope] {
				seen[scope] = true
				selected = append(selected, scope)
			}
		}
		permissions = selected
		grantedScope = strings.Join(selected, " ")
	} else if groupID != "" {
		grantedScope = strings.Join(permissions, " ")
	}
	ttl := time.Duration(client.TokenTTLSeconds) * time.Second
	if ttl < time.Minute || ttl > 24*time.Hour {
		ttl = time.Hour
	}
	actor := "oauth-client:" + client.Name
	if client.Name == "" {
		actor = "oauth-client:" + client.ClientID
	}
	accessToken, err := generateOAuthAccessToken(actor, client.Role, client.TenantID, groupID, departmentID, permissions, ttl, a.jwtSecret)
	if err != nil {
		oauthTokenError(w, http.StatusInternalServerError, "server_error", "could not issue access token")
		return
	}
	go func(id string) {
		if a.store == nil {
			return
		}
		tctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = a.store.TouchOAuthClient(tctx, id)
	}(client.ClientID)
	insertAuditFor(r.Context(), a.store, &store.AuditLog{
		TenantID: client.TenantID, Username: actor, Action: "OAUTH2_TOKEN_ISSUE",
		Details: "client_id=" + client.ClientID + " name=" + client.Name + " role=" + client.Role +
			" token_ttl_seconds=" + intStr(int64(ttl.Seconds())) + " scope=" + grantedScope,
	})
	response := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(ttl.Seconds()),
	}
	if grantedScope != "" {
		response["scope"] = grantedScope
	}
	writeJSON(w, http.StatusOK, response)
}
