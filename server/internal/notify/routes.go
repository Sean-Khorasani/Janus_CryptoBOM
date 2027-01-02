package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	// MaxDeliveryAttempts bounds automatic retries before a delivery is marked failed.
	MaxDeliveryAttempts = 5
	// DefaultRetryInterval is how often the delivery worker scans for due retries.
	DefaultRetryInterval = 15 * time.Second
)

// RouteStore is the subset of store.Store used by notification dispatch/retry.
type RouteStore interface {
	ListNotificationRoutes(ctx context.Context, tenantID string) ([]store.NotificationRoute, error)
	GetNotificationRoute(ctx context.Context, tenantID, routeID string) (*store.NotificationRoute, error)
	InsertNotificationDelivery(ctx context.Context, d *store.NotificationDelivery) error
	RecordNotificationDeliveryAttempt(ctx context.Context, deliveryID, status, lastError string, nextAttemptAt *time.Time, delivered bool) error
	RecentNotificationDelivery(ctx context.Context, routeID, findingID string, since time.Time) (bool, error)
	ListDueNotificationDeliveries(ctx context.Context, limit int) ([]store.NotificationDelivery, error)
}

func defaultHTTPClient() *http.Client {
	return netguard.NewSafeClient(10 * time.Second)
}

// NextRetryDelay returns an exponential backoff with up to 25% jitter for the
// given attempt number (1-based): ~2s, 4s, 8s, 16s ... capped at 5 minutes.
func NextRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	base := math.Pow(2, float64(attempt))
	if base > 300 {
		base = 300
	}
	jitter := 1 + rand.Float64()*0.25
	return time.Duration(base * jitter * float64(time.Second))
}

// QuietUntil reports whether now (UTC) falls inside the route's quiet hours
// (HH:MM) and, if so, the next allowed delivery time. Quiet windows may wrap
// midnight. Empty or equal start/end disables quiet hours.
func QuietUntil(route store.NotificationRoute, now time.Time) (time.Time, bool) {
	if route.QuietStart == "" || route.QuietEnd == "" || route.QuietStart == route.QuietEnd {
		return time.Time{}, false
	}
	startMin, ok1 := parseClock(route.QuietStart)
	endMin, ok2 := parseClock(route.QuietEnd)
	if !ok1 || !ok2 {
		return time.Time{}, false
	}
	utc := now.UTC()
	curMin := utc.Hour()*60 + utc.Minute()
	atMinute := func(dayOffset int, minute int) time.Time {
		return time.Date(utc.Year(), utc.Month(), utc.Day()+dayOffset, minute/60, minute%60, 0, 0, time.UTC)
	}
	if startMin < endMin {
		if curMin >= startMin && curMin < endMin {
			return atMinute(0, endMin), true
		}
		return time.Time{}, false
	}
	// Window wraps midnight: [start, 24:00) U [00:00, end).
	if curMin >= startMin {
		return atMinute(1, endMin), true
	}
	if curMin < endMin {
		return atMinute(0, endMin), true
	}
	return time.Time{}, false
}

func parseClock(v string) (int, bool) {
	var h, m int
	if _, err := fmt.Sscanf(strings.TrimSpace(v), "%d:%d", &h, &m); err != nil {
		return 0, false
	}
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// DispatchOptions controls route selection and dedup behavior for DispatchDetailed.
type DispatchOptions struct {
	// RouteIDs limits delivery to the listed routes (empty means all tenant routes).
	RouteIDs []string
	// IgnoreDedup bypasses the per-route dedup window for this call.
	IgnoreDedup bool
}

// DispatchOutcome reports what happened for one route during DispatchDetailed.
type DispatchOutcome struct {
	RouteID    string `json:"route_id"`
	RouteName  string `json:"route_name,omitempty"`
	Channel    string `json:"channel,omitempty"`
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	DeliveryID string `json:"delivery_id,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Dispatch evaluates every enabled notification route for tenantID and
// delivers the alert, creating persisted delivery rows with dedup, quiet hours
// and retry scheduling. Dedup: a route that already has a non-dedup delivery
// for the same finding within DedupMinutes is skipped.
func Dispatch(ctx context.Context, st RouteStore, tenantID string, alert Alert, client *http.Client, smtpSend SMTPSendFunc) {
	DispatchDetailed(ctx, st, tenantID, alert, DispatchOptions{}, client, smtpSend)
}

// DispatchDetailed is Dispatch with per-route outcomes, optional route filter
// and dedup override. It preserves the same dedup, quiet-hours, severity gate
// and retry semantics as Dispatch.
func DispatchDetailed(ctx context.Context, st RouteStore, tenantID string, alert Alert, opts DispatchOptions, client *http.Client, smtpSend SMTPSendFunc) []DispatchOutcome {
	if tenantID == "" {
		tenantID = "default"
	}
	alert.TenantID = tenantID
	outcomes := []DispatchOutcome{}
	routes, err := st.ListNotificationRoutes(ctx, tenantID)
	if err != nil {
		slog.Warn("load notification routes failed", "tenant", tenantID, "error", err)
		return []DispatchOutcome{{Status: "error", Reason: "route_lookup_failed", Error: err.Error()}}
	}
	filter := map[string]bool{}
	for _, id := range opts.RouteIDs {
		if id = strings.TrimSpace(id); id != "" {
			filter[id] = true
		}
	}
	seen := map[string]bool{}
	now := time.Now()
	for _, route := range routes {
		if len(filter) > 0 && !filter[route.RouteID] {
			continue
		}
		seen[route.RouteID] = true
		outcome := DispatchOutcome{RouteID: route.RouteID, RouteName: route.Name, Channel: route.Channel}
		if !route.Enabled {
			outcome.Status, outcome.Reason = "skipped", "disabled"
			outcomes = append(outcomes, outcome)
			continue
		}
		if alert.Severity < route.MinSeverity {
			outcome.Status, outcome.Reason = "skipped", "severity_below_minimum"
			outcomes = append(outcomes, outcome)
			continue
		}
		if route.DedupMinutes > 0 && !opts.IgnoreDedup {
			recent, derr := st.RecentNotificationDelivery(ctx, route.RouteID, alert.FindingID, now.Add(-time.Duration(route.DedupMinutes)*time.Minute))
			if derr != nil {
				slog.Warn("notification dedup lookup failed", "route_id", route.RouteID, "error", derr)
			} else if recent {
				outcome.Status, outcome.Reason = "skipped", "deduplicated"
				outcomes = append(outcomes, outcome)
				continue
			}
		}
		if next, quiet := QuietUntil(route, now); quiet {
			d := newDelivery(route, alert, "pending")
			d.NextAttemptAt = &next
			if ierr := st.InsertNotificationDelivery(ctx, d); ierr != nil {
				slog.Warn("queue quiet-hours notification failed", "route_id", route.RouteID, "error", ierr)
				outcome.Status, outcome.Reason, outcome.Error = "failed", "queue_failed", ierr.Error()
			} else {
				outcome.Status, outcome.Reason, outcome.DeliveryID = "pending", "quiet_hours", d.DeliveryID
			}
			outcomes = append(outcomes, outcome)
			continue
		}
		d, serr := DispatchToRoute(ctx, st, route, alert, client, smtpSend)
		if serr != nil {
			slog.Warn("notification delivery failed", "route_id", route.RouteID, "finding_id", alert.FindingID, "error", serr)
			outcome.Status, outcome.Error = "failed", serr.Error()
			if d != nil {
				outcome.DeliveryID = d.DeliveryID
				if d.Status != "" {
					outcome.Status = d.Status
				}
			}
			outcomes = append(outcomes, outcome)
			continue
		}
		outcome.Status = "success"
		if d != nil {
			outcome.DeliveryID = d.DeliveryID
		}
		outcomes = append(outcomes, outcome)
	}
	if len(filter) > 0 {
		for _, id := range opts.RouteIDs {
			id = strings.TrimSpace(id)
			if id != "" && !seen[id] {
				seen[id] = true
				outcomes = append(outcomes, DispatchOutcome{RouteID: id, Status: "skipped", Reason: "route_not_found"})
			}
		}
	}
	return outcomes
}

func newDelivery(route store.NotificationRoute, alert Alert, status string) *store.NotificationDelivery {
	payload, _ := json.Marshal(alert)
	subject := alert.summary()
	return &store.NotificationDelivery{
		RouteID:   route.RouteID,
		TenantID:  route.TenantID,
		FindingID: alert.FindingID,
		HostUUID:  alert.HostUUID,
		Channel:   route.Channel,
		Severity:  alert.Severity,
		Subject:   subject,
		Status:    status,
		Payload:   payload,
	}
}

// DispatchToRoute persists a delivery attempt for route and sends it now.
// On failure the delivery is scheduled for retry (status retrying) or marked
// failed after MaxDeliveryAttempts; the error is returned for test-send callers.
func DispatchToRoute(ctx context.Context, st RouteStore, route store.NotificationRoute, alert Alert, client *http.Client, smtpSend SMTPSendFunc) (*store.NotificationDelivery, error) {
	if client == nil {
		client = defaultHTTPClient()
	}
	if smtpSend == nil {
		smtpSend = defaultSMTPSend
	}
	d := newDelivery(route, alert, "pending")
	if err := st.InsertNotificationDelivery(ctx, d); err != nil {
		return nil, err
	}
	return d, deliverExisting(ctx, st, route, d, alert, client, smtpSend)
}

func deliverExisting(ctx context.Context, st RouteStore, route store.NotificationRoute, d *store.NotificationDelivery, alert Alert, client *http.Client, smtpSend SMTPSendFunc) error {
	sendErr := SendRoute(ctx, route, alert, client, smtpSend)
	attempts := d.Attempts + 1
	if sendErr == nil {
		if err := st.RecordNotificationDeliveryAttempt(ctx, d.DeliveryID, "success", "", nil, true); err != nil {
			return err
		}
		d.Attempts = attempts
		d.Status = "success"
		now := time.Now()
		d.DeliveredAt = &now
		d.NextAttemptAt = nil
		d.LastError = ""
		return nil
	}
	status := "retrying"
	var next *time.Time
	if attempts >= MaxDeliveryAttempts {
		status = "failed"
	} else {
		t := time.Now().Add(NextRetryDelay(attempts))
		next = &t
	}
	if err := st.RecordNotificationDeliveryAttempt(ctx, d.DeliveryID, status, sendErr.Error(), next, false); err != nil {
		return err
	}
	d.Attempts = attempts
	d.Status = status
	d.LastError = sendErr.Error()
	d.NextAttemptAt = next
	return sendErr
}

// RunDeliveryWorker retries due pending/retrying deliveries until ctx is done.
func RunDeliveryWorker(ctx context.Context, st RouteStore, interval time.Duration, client *http.Client, smtpSend SMTPSendFunc) {
	if interval <= 0 {
		interval = DefaultRetryInterval
	}
	if client == nil {
		client = defaultHTTPClient()
	}
	if smtpSend == nil {
		smtpSend = defaultSMTPSend
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ProcessDueDeliveries(ctx, st, client, smtpSend)
		}
	}
}

// ProcessDueDeliveries sends due retries once and returns how many were handled.
func ProcessDueDeliveries(ctx context.Context, st RouteStore, client *http.Client, smtpSend SMTPSendFunc) int {
	if client == nil {
		client = defaultHTTPClient()
	}
	if smtpSend == nil {
		smtpSend = defaultSMTPSend
	}
	due, err := st.ListDueNotificationDeliveries(ctx, 50)
	if err != nil {
		slog.Warn("load due notification deliveries failed", "error", err)
		return 0
	}
	handled := 0
	for i := range due {
		d := due[i]
		route, err := st.GetNotificationRoute(ctx, d.TenantID, d.RouteID)
		if err != nil || route == nil {
			msg := "route no longer exists"
			if err != nil {
				msg = err.Error()
			}
			_ = st.RecordNotificationDeliveryAttempt(ctx, d.DeliveryID, "failed", msg, nil, false)
			handled++
			continue
		}
		if !route.Enabled {
			_ = st.RecordNotificationDeliveryAttempt(ctx, d.DeliveryID, "failed", "route disabled", nil, false)
			handled++
			continue
		}
		var alert Alert
		if len(d.Payload) > 0 {
			_ = json.Unmarshal(d.Payload, &alert)
		}
		if alert.FindingID == "" {
			alert.FindingID = d.FindingID
		}
		if alert.Title == "" {
			alert.Title = d.Subject
		}
		alert.TenantID = d.TenantID
		_ = deliverExisting(ctx, st, *route, &d, alert, client, smtpSend)
		handled++
	}
	return handled
}

// SendRoute performs one channel delivery attempt for a route.
func SendRoute(ctx context.Context, route store.NotificationRoute, alert Alert, client *http.Client, smtpSend SMTPSendFunc) error {
	if client == nil {
		client = defaultHTTPClient()
	}
	if smtpSend == nil {
		smtpSend = defaultSMTPSend
	}
	target := strings.TrimSpace(route.Target)
	switch strings.ToLower(strings.TrimSpace(route.Channel)) {
	case "slack":
		if target == "" {
			return fmt.Errorf("slack route has no webhook target")
		}
		return postSlack(ctx, client, target, alert)
	case "teams":
		if target == "" {
			return fmt.Errorf("teams route has no webhook target")
		}
		return postTeams(ctx, client, target, alert)
	case "webhook":
		if target == "" {
			return fmt.Errorf("webhook route has no URL target")
		}
		return postWebhookRoute(ctx, client, target, route.Config["secret"], alert)
	case "pagerduty":
		if target == "" {
			return fmt.Errorf("pagerduty route has no routing key target")
		}
		return postPagerDutyRoute(ctx, client, target, alert)
	case "opsgenie":
		if target == "" {
			return fmt.Errorf("opsgenie route has no API key target")
		}
		return postOpsgenie(ctx, client, target, route.Config["region"], alert)
	case "splunk_hec":
		if target == "" {
			return fmt.Errorf("splunk_hec route has no HEC URL target")
		}
		token := strings.TrimSpace(route.Config["token"])
		if token == "" {
			return fmt.Errorf("splunk_hec route has no HEC token")
		}
		return postSplunkHEC(ctx, client, target, token, route.Config, alert)
	case "jira":
		if target == "" {
			return fmt.Errorf("jira route has no base URL target")
		}
		return postJiraIssue(ctx, client, target, route.Config, alert)
	case "servicenow":
		if target == "" {
			return fmt.Errorf("servicenow route has no instance URL target")
		}
		return postServiceNowIncident(ctx, client, target, route.Config, alert)
	case "elastic":
		if target == "" {
			return fmt.Errorf("elastic route has no URL target")
		}
		return postElasticEvent(ctx, client, target, route.Config, alert)
	case "sentinel":
		if target == "" {
			return fmt.Errorf("sentinel route has no workspace URL target")
		}
		return postSentinelEvent(ctx, client, target, route.Config, alert)
	case "qradar":
		if target == "" {
			return fmt.Errorf("qradar route has no console URL target")
		}
		return postQRadarOffense(ctx, client, target, route.Config, alert)
	case "email":
		return sendEmailRoute(route, alert, smtpSend)
	default:
		return fmt.Errorf("unsupported notification channel %q", route.Channel)
	}
}

func alertText(a Alert) string {
	host := firstNonEmpty(a.Hostname, a.HostUUID, "unknown-host")
	return fmt.Sprintf(":rotating_light: *%s*\n*Host:* %s\n*Algorithm:* %s\n*Rule:* %s\n*Finding:* `%s`\n%s",
		a.Title, host, a.Algorithm, a.PolicyRule, a.FindingID, a.Description)
}

func postSlack(ctx context.Context, client *http.Client, url string, a Alert) error {
	body, _ := json.Marshal(map[string]string{"text": alertText(a)})
	return postJSON(ctx, client, url, body, nil)
}

func postTeams(ctx context.Context, client *http.Client, url string, a Alert) error {
	body, _ := json.Marshal(map[string]any{
		"@type":      "MessageCard",
		"@context":   "https://schema.org/extensions",
		"summary":    a.summary(),
		"themeColor": "D33F49",
		"text":       alertText(a),
	})
	return postJSON(ctx, client, url, body, nil)
}

func postWebhookRoute(ctx context.Context, client *http.Client, url, secret string, a Alert) error {
	body, _ := json.Marshal(a)
	headers := map[string]string{"Content-Type": "application/json"}
	if secret != "" {
		headers["X-Janus-Token"] = secret
		headers["X-Janus-Signature"] = signBody(secret, body)
	}
	return postWithHeaders(ctx, client, url, body, headers, nil)
}

func postPagerDutyRoute(ctx context.Context, client *http.Client, routingKey string, a Alert) error {
	payload := map[string]any{
		"routing_key":  routingKey,
		"event_action": "trigger",
		"dedup_key":    a.dedupKey(),
		"payload": map[string]any{
			"summary":   a.summary(),
			"source":    firstNonEmpty(a.Hostname, a.HostUUID, "janus"),
			"severity":  "critical",
			"component": a.Algorithm,
			"group":     a.PolicyRule,
			"class":     "cryptographic-finding",
			"custom_details": map[string]any{
				"finding_id":  a.FindingID,
				"description": a.Description,
				"policy_rule": a.PolicyRule,
			},
		},
	}
	body, _ := json.Marshal(payload)
	return postJSON(ctx, client, "https://events.pagerduty.com/v2/enqueue", body, func(code int) bool {
		return code == http.StatusAccepted || (code >= 200 && code < 300)
	})
}

func postOpsgenie(ctx context.Context, client *http.Client, apiKey, region string, a Alert) error {
	base := "https://api.opsgenie.com"
	if strings.EqualFold(strings.TrimSpace(region), "eu") {
		base = "https://api.eu.opsgenie.com"
	}
	payload := map[string]any{
		"message":     a.summary(),
		"alias":       a.dedupKey(),
		"description": fmt.Sprintf("%s\nHost: %s\nFinding: %s\nRule: %s", a.Description, firstNonEmpty(a.Hostname, a.HostUUID), a.FindingID, a.PolicyRule),
		"priority":    "P1",
		"tags":        []string{"janus", "cryptographic-finding"},
	}
	body, _ := json.Marshal(payload)
	return postWithHeaders(ctx, client, base+"/v2/alerts", body, map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "GenieKey " + apiKey,
	}, func(code int) bool { return code >= 200 && code < 300 })
}

func postSplunkHEC(ctx context.Context, client *http.Client, url, token string, cfg map[string]string, a Alert) error {
	host := firstNonEmpty(a.Hostname, a.HostUUID, "janus")
	event := map[string]any{
		"title":       a.Title,
		"severity":    a.Severity,
		"hostname":    a.Hostname,
		"host_uuid":   a.HostUUID,
		"algorithm":   a.Algorithm,
		"finding_id":  a.FindingID,
		"policy_rule": a.PolicyRule,
		"description": a.Description,
		"dedup_key":   a.dedupKey(),
		"tenant_id":   a.TenantID,
	}
	payload := map[string]any{
		"time":       time.Now().Unix(),
		"host":       host,
		"source":     firstNonEmpty(cfg["source"], "janus"),
		"sourcetype": firstNonEmpty(cfg["sourcetype"], "janus:crypto:finding"),
		"event":      event,
	}
	if index := strings.TrimSpace(cfg["index"]); index != "" {
		payload["index"] = index
	}
	body, _ := json.Marshal(payload)
	return postWithHeaders(ctx, client, url, body, map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Splunk " + token,
	}, func(code int) bool { return code >= 200 && code < 300 })
}

func itsmDescription(a Alert) string {
	return fmt.Sprintf("%s\n\nHost: %s\nAlgorithm: %s\nRule: %s\nFinding: %s",
		a.Description, firstNonEmpty(a.Hostname, a.HostUUID, "unknown"), a.Algorithm, a.PolicyRule, a.FindingID)
}

func postJiraIssue(ctx context.Context, client *http.Client, baseURL string, cfg map[string]string, a Alert) error {
	email := strings.TrimSpace(cfg["email"])
	token := strings.TrimSpace(cfg["api_token"])
	project := strings.ToUpper(strings.TrimSpace(cfg["project_key"]))
	if email == "" || token == "" || project == "" {
		return fmt.Errorf("jira route requires email, api_token and project_key config")
	}
	issueType := firstNonEmpty(cfg["issue_type"], "Task")
	payload := map[string]any{
		"fields": map[string]any{
			"project":     map[string]string{"key": project},
			"summary":     a.summary(),
			"description": itsmDescription(a),
			"issuetype":   map[string]string{"name": issueType},
			"labels":      []string{"janus", "crypto-finding"},
		},
	}
	body, _ := json.Marshal(payload)
	auth := base64.StdEncoding.EncodeToString([]byte(email + ":" + token))
	endpoint := strings.TrimRight(baseURL, "/") + "/rest/api/3/issue"
	return postWithHeaders(ctx, client, endpoint, body, map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Basic " + auth,
	}, func(code int) bool { return code >= 200 && code < 300 })
}

func postServiceNowIncident(ctx context.Context, client *http.Client, baseURL string, cfg map[string]string, a Alert) error {
	username := strings.TrimSpace(cfg["username"])
	password := cfg["password"]
	if username == "" || password == "" {
		return fmt.Errorf("servicenow route requires username and password config")
	}
	urgency := firstNonEmpty(cfg["urgency"], "2")
	payload := map[string]any{
		"short_description": a.summary(),
		"description":       itsmDescription(a),
		"urgency":           urgency,
		"impact":            urgency,
		"category":          firstNonEmpty(cfg["category"], "security"),
	}
	body, _ := json.Marshal(payload)
	auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	endpoint := strings.TrimRight(baseURL, "/") + "/api/now/table/incident"
	return postWithHeaders(ctx, client, endpoint, body, map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Basic " + auth,
	}, func(code int) bool { return code >= 200 && code < 300 })
}

func postElasticEvent(ctx context.Context, client *http.Client, url string, cfg map[string]string, a Alert) error {
	severityLabel := "low"
	switch {
	case a.Severity >= 5:
		severityLabel = "critical"
	case a.Severity == 4:
		severityLabel = "high"
	case a.Severity == 3:
		severityLabel = "medium"
	}
	payload := map[string]any{
		"@timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"event": map[string]any{
			"kind":     "alert",
			"category": []string{"security"},
			"action":   "crypto-compliance-finding",
			"dataset":  firstNonEmpty(cfg["dataset"], "janus.finding"),
			"severity": a.Severity,
			"id":       a.FindingID,
		},
		"message": a.summary(),
		"rule":    map[string]any{"id": a.PolicyRule, "name": a.Title},
		"host":    map[string]any{"hostname": firstNonEmpty(a.Hostname, a.HostUUID, "unknown"), "id": a.HostUUID},
		"janus": map[string]any{
			"finding_id":   a.FindingID,
			"tenant_id":    a.TenantID,
			"severity":     a.Severity,
			"severity_tag": severityLabel,
			"algorithm":    a.Algorithm,
			"policy_rule":  a.PolicyRule,
			"description":  a.Description,
			"dedup_key":    a.dedupKey(),
		},
	}
	body, _ := json.Marshal(payload)
	headers := map[string]string{"Content-Type": "application/json"}
	if key := strings.TrimSpace(cfg["api_key"]); key != "" {
		headers["Authorization"] = "ApiKey " + key
	}
	return postWithHeaders(ctx, client, url, body, headers, func(code int) bool { return code >= 200 && code < 300 })
}

func severityMarker(sev int) string {
	switch {
	case sev >= 5:
		return "critical"
	case sev == 4:
		return "high"
	case sev == 3:
		return "medium"
	case sev == 2:
		return "low"
	default:
		return "info"
	}
}

// postSentinelEvent sends a finding to the Microsoft Sentinel / Log Analytics
// Data Collector API using SharedKey HMAC-SHA256 authorization.
func postSentinelEvent(ctx context.Context, client *http.Client, endpoint string, cfg map[string]string, a Alert) error {
	workspaceID := strings.TrimSpace(cfg["workspace_id"])
	sharedKey := strings.TrimSpace(cfg["shared_key"])
	if workspaceID == "" || sharedKey == "" {
		return fmt.Errorf("sentinel route requires workspace_id and shared_key")
	}
	keyBytes, err := base64.StdEncoding.DecodeString(sharedKey)
	if err != nil || len(keyBytes) == 0 {
		return fmt.Errorf("sentinel shared_key must be valid base64")
	}
	logType := strings.TrimSpace(cfg["log_type"])
	if logType == "" {
		logType = "JanusFindings"
	}
	record := map[string]any{
		"TimeGenerated": time.Now().UTC().Format(time.RFC3339),
		"FindingId":     a.FindingID,
		"TenantId":      a.TenantID,
		"Title":         a.Title,
		"Hostname":      firstNonEmpty(a.Hostname, a.HostUUID, "unknown"),
		"HostUUID":      a.HostUUID,
		"Algorithm":     a.Algorithm,
		"PolicyRule":    a.PolicyRule,
		"Description":   a.Description,
		"Severity":      a.Severity,
		"SeverityTag":   severityMarker(a.Severity),
		"DedupKey":      a.dedupKey(),
	}
	body, _ := json.Marshal([]map[string]any{record})
	date := time.Now().UTC().Format(http.TimeFormat)
	stringToSign := fmt.Sprintf("POST\n%d\napplication/json\nx-ms-date:%s\n/api/logs", len(body), date)
	mac := hmac.New(sha256.New, keyBytes)
	mac.Write([]byte(stringToSign))
	signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	headers := map[string]string{
		"Content-Type":         "application/json",
		"Authorization":        "SharedKey " + workspaceID + ":" + signature,
		"Log-Type":             logType,
		"x-ms-date":            date,
		"time-generated-field": "TimeGenerated",
	}
	return postWithHeaders(ctx, client, endpoint, body, headers, func(code int) bool { return code >= 200 && code < 300 })
}

// postQRadarOffense creates a QRadar offense through the REST API using the
// SEC token header.
func postQRadarOffense(ctx context.Context, client *http.Client, baseURL string, cfg map[string]string, a Alert) error {
	token := strings.TrimSpace(cfg["sec_token"])
	if token == "" {
		return fmt.Errorf("qradar route has no SEC token")
	}
	sev := a.Severity
	if sev < 1 {
		sev = 1
	}
	if sev > 5 {
		sev = 5
	}
	scaled := sev * 2
	payload := map[string]any{
		"description": a.summary(),
		"severity":    scaled,
		"magnitude":   scaled,
		"credibility": scaled,
		"relevance":   scaled,
		"source":      firstNonEmpty(a.Hostname, a.HostUUID, "janus"),
		"event_count": 1,
		"flow_count":  0,
	}
	body, _ := json.Marshal(payload)
	url := strings.TrimRight(baseURL, "/") + "/api/siem/offenses"
	headers := map[string]string{
		"Content-Type": "application/json",
		"SEC":          token,
	}
	return postWithHeaders(ctx, client, url, body, headers, func(code int) bool { return code >= 200 && code < 300 })
}

func sendEmailRoute(route store.NotificationRoute, a Alert, smtpSend SMTPSendFunc) error {
	toRaw := route.Target
	if toRaw == "" {
		toRaw = route.Config["to"]
	}
	var to []string
	for _, addr := range strings.Split(toRaw, ",") {
		if addr = strings.TrimSpace(addr); addr != "" {
			to = append(to, addr)
		}
	}
	addr := strings.TrimSpace(route.Config["smtp_addr"])
	from := strings.TrimSpace(route.Config["smtp_from"])
	if addr == "" || from == "" || len(to) == 0 {
		return fmt.Errorf("email route requires target recipients plus smtp_addr and smtp_from config")
	}
	var auth smtp.Auth
	if route.Config["smtp_username"] != "" {
		host := addr
		if i := strings.LastIndex(addr, ":"); i > 0 {
			host = addr[:i]
		}
		auth = smtp.PlainAuth("", route.Config["smtp_username"], route.Config["smtp_password"], host)
	}
	return smtpSend(addr, auth, from, to, buildEmail(from, to, a))
}

func signBody(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func postWithHeaders(ctx context.Context, client *http.Client, url string, body []byte, headers map[string]string, accept func(int) bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	if accept != nil {
		ok = accept(resp.StatusCode)
	}
	if !ok {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}
