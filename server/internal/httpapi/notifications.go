package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/notify"
	"github.com/janus-cbom/janus/server/internal/store"
)

// notificationsDispatch handles tenant-scoped notification route management,
// delivery history and test sends:
//
//	GET/POST   /api/notifications/routes
//	GET/PUT/DELETE /api/notifications/routes/{id}
//	GET        /api/notifications/deliveries?route_id=&limit=
//	POST       /api/notifications/test   {"route_id":"..."}
func (a *API) notificationsDispatch(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/notifications/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	switch parts[0] {
	case "routes":
		if len(parts) >= 2 && parts[1] != "" {
			a.notificationRouteByID(w, r, tenant, parts[1])
			return
		}
		a.notificationRoutes(w, r, tenant)
	case "deliveries":
		a.notificationDeliveries(w, r, tenant)
	case "test":
		a.notificationTest(w, r, tenant)
	default:
		http.NotFound(w, r)
	}
}

func (a *API) notificationRoutes(w http.ResponseWriter, r *http.Request, tenant string) {
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListNotificationRoutes(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.NotificationRoute{}
		}
		for i := range list {
			list[i] = maskNotificationRoute(list[i])
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var route store.NotificationRoute
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&route); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		route.RouteID = uuid.NewString()
		route.TenantID = tenant
		username, _ := r.Context().Value(UserContextKey).(string)
		route.CreatedBy = username
		if err := validateNotificationRoute(&route); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := a.store.InsertNotificationRoute(r.Context(), &route); err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: username, Action: "NOTIFICATION_ROUTE_CREATE",
			Details: fmt.Sprintf("route_id=%s tenant=%s channel=%s name=%s", route.RouteID, tenant, route.Channel, route.Name),
		})
		writeJSON(w, http.StatusCreated, maskNotificationRoute(route))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *API) notificationRouteByID(w http.ResponseWriter, r *http.Request, tenant, routeID string) {
	switch r.Method {
	case http.MethodGet:
		route, err := a.store.GetNotificationRoute(r.Context(), tenant, routeID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "notification route not found"})
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, maskNotificationRoute(*route))
	case http.MethodPut:
		if !requireWriteRole(w, r) {
			return
		}
		existing, err := a.store.GetNotificationRoute(r.Context(), tenant, routeID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "notification route not found"})
				return
			}
			writeError(w, err)
			return
		}
		var incoming store.NotificationRoute
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		incoming.RouteID = routeID
		incoming.TenantID = tenant
		incoming.CreatedBy = existing.CreatedBy
		mergeMaskedRouteSecrets(existing, &incoming)
		if err := validateNotificationRoute(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := a.store.UpdateNotificationRoute(r.Context(), &incoming); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "notification route not found"})
				return
			}
			writeError(w, err)
			return
		}
		username, _ := r.Context().Value(UserContextKey).(string)
		a.insertAudit(r, &store.AuditLog{
			Username: username, Action: "NOTIFICATION_ROUTE_UPDATE",
			Details: fmt.Sprintf("route_id=%s tenant=%s channel=%s enabled=%t", routeID, tenant, incoming.Channel, incoming.Enabled),
		})
		writeJSON(w, http.StatusOK, maskNotificationRoute(incoming))
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		if err := a.store.DeleteNotificationRoute(r.Context(), tenant, routeID); err != nil {
			writeError(w, err)
			return
		}
		username, _ := r.Context().Value(UserContextKey).(string)
		a.insertAudit(r, &store.AuditLog{
			Username: username, Action: "NOTIFICATION_ROUTE_DELETE",
			Details: fmt.Sprintf("route_id=%s tenant=%s", routeID, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "route_id": routeID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *API) notificationDeliveries(w http.ResponseWriter, r *http.Request, tenant string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	routeID := r.URL.Query().Get("route_id")
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 500 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 500"})
			return
		}
		limit = n
	}
	var cursor *store.DeliveryCursor
	if rawCursor := strings.TrimSpace(r.URL.Query().Get("cursor")); rawCursor != "" {
		decoded, err := decodeDeliveryCursor(rawCursor)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cursor = decoded
	}
	list, total, err := a.store.ListNotificationDeliveries(r.Context(), tenant, routeID, limit, cursor)
	if err != nil {
		writeError(w, err)
		return
	}
	if list == nil {
		list = []store.NotificationDelivery{}
	}
	w.Header().Set("X-Total-Count", intStr(total))
	if len(list) == limit && len(list) > 0 {
		last := list[len(list)-1]
		w.Header().Set("X-Next-Cursor", encodeDeliveryCursor(last.CreatedAt, last.DeliveryID))
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) notificationTest(w http.ResponseWriter, r *http.Request, tenant string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	var req struct {
		RouteID string `json:"route_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	route, err := a.store.GetNotificationRoute(r.Context(), tenant, strings.TrimSpace(req.RouteID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "notification route not found"})
			return
		}
		writeError(w, err)
		return
	}
	alert := notify.Alert{
		Title:       "Test notification from Janus CryptoBOM",
		Severity:    5,
		Hostname:    "janus-test",
		HostUUID:    "00000000-0000-0000-0000-000000000000",
		Algorithm:   "RSA-2048",
		FindingID:   "test-" + uuid.NewString(),
		Description: "Synthetic critical alert triggered from the notification route test button.",
		PolicyRule:  "TEST-ROUTE",
		TenantID:    tenant,
	}
	delivery, sendErr := notify.DispatchToRoute(r.Context(), a.store, *route, alert, nil, nil)
	username, _ := r.Context().Value(UserContextKey).(string)
	a.insertAudit(r, &store.AuditLog{
		Username: username, Action: "NOTIFICATION_ROUTE_TEST",
		Details: fmt.Sprintf("route_id=%s tenant=%s success=%t", route.RouteID, tenant, sendErr == nil),
	})
	resp := map[string]any{"route_id": route.RouteID, "success": sendErr == nil, "status": "failed"}
	if delivery != nil {
		resp["delivery_id"] = delivery.DeliveryID
		resp["status"] = delivery.Status
	}
	if sendErr != nil {
		resp["error"] = sendErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func maskNotificationRoute(route store.NotificationRoute) store.NotificationRoute {
	switch strings.ToLower(route.Channel) {
	case "slack", "teams", "webhook", "pagerduty", "opsgenie", "splunk_hec", "jira", "servicenow", "elastic", "sentinel", "qradar":
		if route.Target != "" {
			route.Target = maskedSecret
		}
	}
	masked := map[string]string{}
	for k, v := range route.Config {
		lk := strings.ToLower(k)
		isSecret := strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token")
		if strings.Contains(lk, "key") && lk != "project_key" {
			isSecret = true
		}
		if isSecret && v != "" {
			v = maskedSecret
		}
		masked[k] = v
	}
	route.Config = masked
	return route
}

func mergeMaskedRouteSecrets(existing, incoming *store.NotificationRoute) {
	if incoming.Target == maskedSecret {
		incoming.Target = existing.Target
	}
	if incoming.Config == nil {
		incoming.Config = map[string]string{}
	}
	for k, v := range incoming.Config {
		if v == maskedSecret {
			if old, ok := existing.Config[k]; ok {
				incoming.Config[k] = old
			}
		}
	}
	for k, old := range existing.Config {
		lk := strings.ToLower(k)
		isSecret := strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") ||
			(strings.Contains(lk, "key") && lk != "project_key")
		if _, present := incoming.Config[k]; !present && isSecret {
			incoming.Config[k] = old
		}
	}
}

func validateNotificationRoute(route *store.NotificationRoute) error {
	route.Name = strings.TrimSpace(route.Name)
	route.Channel = strings.ToLower(strings.TrimSpace(route.Channel))
	route.Target = strings.TrimSpace(route.Target)
	if route.Name == "" || len(route.Name) > 128 {
		return fmt.Errorf("name is required (max 128 chars)")
	}
	if route.MinSeverity == 0 {
		route.MinSeverity = 5
	}
	if route.MinSeverity < 1 || route.MinSeverity > 5 {
		return fmt.Errorf("min_severity must be 1-5")
	}
	if route.DedupMinutes < 0 || route.DedupMinutes > 10080 {
		return fmt.Errorf("dedup_minutes must be 0-10080")
	}
	if route.DedupMinutes == 0 {
		route.DedupMinutes = 60
	}
	if (route.QuietStart == "") != (route.QuietEnd == "") {
		return fmt.Errorf("quiet_start and quiet_end must be set together")
	}
	for _, clock := range []string{route.QuietStart, route.QuietEnd} {
		if clock == "" {
			continue
		}
		if _, err := time.Parse("15:04", clock); err != nil {
			return fmt.Errorf("quiet hours must be HH:MM (24h UTC)")
		}
	}
	allowedKeys := map[string]map[string]bool{
		"slack":      {"secret": true},
		"teams":      {"secret": true},
		"webhook":    {"secret": true},
		"pagerduty":  {},
		"opsgenie":   {"region": true},
		"splunk_hec": {"token": true, "index": true, "source": true, "sourcetype": true},
		"jira":       {"email": true, "api_token": true, "project_key": true, "issue_type": true},
		"servicenow": {"username": true, "password": true, "urgency": true, "category": true},
		"elastic":    {"api_key": true, "dataset": true},
		"sentinel":   {"workspace_id": true, "shared_key": true, "log_type": true},
		"qradar":     {"sec_token": true},
		"email":      {"smtp_addr": true, "smtp_from": true, "smtp_username": true, "smtp_password": true, "to": true},
	}
	keys, ok := allowedKeys[route.Channel]
	if !ok {
		return fmt.Errorf("unsupported channel %q (expected slack, teams, webhook, email, pagerduty, opsgenie, splunk_hec, jira, servicenow, elastic, sentinel or qradar)", route.Channel)
	}
	for k, v := range route.Config {
		if !keys[k] {
			return fmt.Errorf("unsupported config key %q for channel %s", k, route.Channel)
		}
		if len(v) > 256 || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("config %s must be at most 256 characters without control characters", k)
		}
	}
	switch route.Channel {
	case "slack", "teams", "webhook", "splunk_hec", "jira", "servicenow", "elastic", "sentinel", "qradar":
		if route.Target == "" {
			return fmt.Errorf("target URL is required for %s", route.Channel)
		}
		if err := validateWebhookURL(route.Target); err != nil {
			return err
		}
		if route.Channel == "splunk_hec" && strings.TrimSpace(route.Config["token"]) == "" {
			return fmt.Errorf("splunk_hec route requires config token")
		}
		if route.Channel == "jira" {
			email := strings.TrimSpace(route.Config["email"])
			if email == "" || !strings.Contains(email, "@") {
				return fmt.Errorf("jira route requires config email")
			}
			if strings.TrimSpace(route.Config["api_token"]) == "" {
				return fmt.Errorf("jira route requires config api_token")
			}
			projectKey := strings.ToUpper(strings.TrimSpace(route.Config["project_key"]))
			if !validJiraProjectKey(projectKey) {
				return fmt.Errorf("jira config project_key must be 2-20 letters/digits/underscore starting with a letter")
			}
			route.Config["project_key"] = projectKey
		}
		if route.Channel == "servicenow" {
			if strings.TrimSpace(route.Config["username"]) == "" {
				return fmt.Errorf("servicenow route requires config username")
			}
			if route.Config["password"] == "" {
				return fmt.Errorf("servicenow route requires config password")
			}
			if urgency := strings.TrimSpace(route.Config["urgency"]); urgency != "" && urgency != "1" && urgency != "2" && urgency != "3" {
				return fmt.Errorf("servicenow urgency must be 1, 2 or 3")
			}
		}
		if route.Channel == "sentinel" {
			if strings.TrimSpace(route.Config["workspace_id"]) == "" {
				return fmt.Errorf("sentinel route requires config workspace_id")
			}
			sharedKey := strings.TrimSpace(route.Config["shared_key"])
			if sharedKey == "" {
				return fmt.Errorf("sentinel route requires config shared_key")
			}
			if decoded, err := base64.StdEncoding.DecodeString(sharedKey); err != nil || len(decoded) == 0 {
				return fmt.Errorf("sentinel shared_key must be valid base64")
			}
			if logType := strings.TrimSpace(route.Config["log_type"]); logType != "" && !validSentinelLogType(logType) {
				return fmt.Errorf("sentinel log_type must be 1-100 letters/digits/underscores")
			}
		}
		if route.Channel == "qradar" && strings.TrimSpace(route.Config["sec_token"]) == "" {
			return fmt.Errorf("qradar route requires config sec_token")
		}
	case "pagerduty", "opsgenie":
		if route.Target == "" {
			return fmt.Errorf("target routing/API key is required for %s", route.Channel)
		}
	case "email":
		if route.Target == "" && strings.TrimSpace(route.Config["to"]) == "" {
			return fmt.Errorf("target recipients are required for email")
		}
		if !strings.Contains(firstNonEmptyString(route.Target, route.Config["to"]), "@") {
			return fmt.Errorf("email target must contain a valid recipient address")
		}
		if strings.TrimSpace(route.Config["smtp_addr"]) == "" || strings.TrimSpace(route.Config["smtp_from"]) == "" {
			return fmt.Errorf("email route requires config smtp_addr and smtp_from")
		}
	}
	return nil
}

func validSentinelLogType(logType string) bool {
	if len(logType) < 1 || len(logType) > 100 {
		return false
	}
	for i := 0; i < len(logType); i++ {
		c := logType[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func validJiraProjectKey(key string) bool {
	if len(key) < 2 || len(key) > 20 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if i == 0 {
			if c < 'A' || c > 'Z' {
				return false
			}
			continue
		}
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
