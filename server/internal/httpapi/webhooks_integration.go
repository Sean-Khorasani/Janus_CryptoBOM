package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/webhooksign"
)

const (
	webhookMaxAttempts       = 5
	webhookMaxBackoff        = time.Hour
	webhookDeliveryRetention = 30 * 24 * time.Hour
	webhookDeliveryTimeout   = 10 * time.Second
)

var webhookDeliveryStatuses = map[string]bool{
	"pending":    true,
	"delivering": true,
	"retrying":   true,
	"delivered":  true,
	"dlq":        true,
}

type webhookEventDoc struct {
	EventType      string         `json:"event_type"`
	Version        string         `json:"version"`
	Description    string         `json:"description"`
	PayloadExample map[string]any `json:"payload_example,omitempty"`
}

func webhookEventCatalog() map[string]any {
	return map[string]any{
		"events": []webhookEventDoc{
			{
				EventType:   "janus.finding.critical",
				Version:     "1.0",
				Description: "One critical finding (severity 5) from an ingested telemetry scan; the SIEM/SOAR integration contract.",
				PayloadExample: map[string]any{
					"event_type":    "janus.finding.critical",
					"event_version": "1.0",
					"timestamp":     "2027-01-01T00:00:00Z",
					"source":        map[string]any{"product": "Janus CryptoBOM", "host_uuid": "host-uuid"},
					"finding": map[string]any{
						"finding_id": "f-123", "rule_id": "JANUS-PQC-001",
						"severity": 5, "severity_label": "critical",
						"algorithm": "RSA-2048", "asset_ref": "host-uuid:/etc/nginx/nginx.conf:10",
					},
					"remediation": map[string]any{
						"rule_hint":            "migrate to ML-DSA-65",
						"migration_target_kem": "X25519MLKEM768",
						"migration_target_sig": "ML-DSA-65",
					},
				},
			},
			{
				EventType:   "janus.webhook.test",
				Version:     "1.0",
				Description: "Synthetic event produced by POST /api/webhooks/test to verify URL, signature and retry handling.",
				PayloadExample: map[string]any{
					"event_type":    "janus.webhook.test",
					"event_version": "1.0",
					"timestamp":     "2027-01-01T00:00:00Z",
					"source":        map[string]any{"product": "Janus CryptoBOM", "tenant_id": "default", "test": true},
					"message":       "Synthetic test event from Janus CryptoBOM",
				},
			},
		},
		"signing": map[string]any{
			"algorithm":     "HMAC-SHA256",
			"header":        "X-Janus-Signature",
			"format":        "sha256=<hex HMAC of exact raw request body>",
			"token_header":  "X-Janus-Token",
			"event_header":  "X-Janus-Event",
			"event_id":      "X-Janus-Event-ID",
			"delivery_id":   "X-Janus-Delivery-ID",
			"dedup_advice":  "Deduplicate on X-Janus-Event-ID and X-Janus-Delivery-ID; retries reuse the same delivery and event ids.",
			"secret_source": "secret_token set when creating the webhook via POST /api/webhooks; masked on reads.",
		},
		"delivery": map[string]any{
			"max_attempts":   webhookMaxAttempts,
			"backoff":        "exponential from JANUS_WEBHOOK_RETRY_BASE (default 5s), capped at 1h",
			"working_status": "delivering",
			"retry_status":   "retrying",
			"success_status": "delivered",
			"dlq_status":     "dlq",
			"retry_endpoint": "POST /api/webhooks/deliveries/{id}/retry",
			"at_least_once":  true,
		},
	}
}

// webhookEvents handles GET /api/webhooks/events (event + signing catalog).
func (a *API) webhookEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, webhookEventCatalog())
}

// webhookTest handles POST /api/webhooks/test {"webhook_id":"..."} by
// enqueueing a durable signed janus.webhook.test delivery for the caller tenant.
func (a *API) webhookTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	var req struct {
		WebhookID string `json:"webhook_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	webhookID := strings.TrimSpace(req.WebhookID)
	if webhookID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "webhook_id is required"})
		return
	}
	tenant := TenantFromContext(r.Context())
	webhooks, err := a.store.GetWebhooks(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	var target *store.Webhook
	for i := range webhooks {
		if webhooks[i].WebhookID == webhookID {
			target = &webhooks[i]
			break
		}
	}
	if target == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "webhook not found"})
		return
	}
	if !target.Active {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "webhook is disabled"})
		return
	}
	eventID := uuid.NewString()
	payload, _ := json.Marshal(map[string]any{
		"event_type":    "janus.webhook.test",
		"event_version": "1.0",
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
		"source": map[string]any{
			"product":   "Janus CryptoBOM",
			"tenant_id": tenant,
			"test":      true,
		},
		"message": "Synthetic test event from Janus CryptoBOM",
	})
	now := time.Now()
	delivery := &store.WebhookDelivery{
		WebhookID:     target.WebhookID,
		TenantID:      tenant,
		EventType:     "janus.webhook.test",
		EventID:       eventID,
		Payload:       payload,
		Status:        "pending",
		NextAttemptAt: &now,
	}
	if err := a.store.InsertWebhookDelivery(r.Context(), delivery); err != nil {
		writeError(w, err)
		return
	}
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "WEBHOOK_TEST_SEND",
		Details:  fmt.Sprintf("webhook_id=%s delivery_id=%s tenant=%s", target.WebhookID, delivery.DeliveryID, tenant),
	})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"delivery_id": delivery.DeliveryID,
		"webhook_id":  target.WebhookID,
		"tenant_id":   tenant,
		"event_type":  delivery.EventType,
		"event_id":    eventID,
		"status":      delivery.Status,
	})
}

// webhookDeliveries handles GET /api/webhooks/deliveries?status=&webhook_id=&limit=.
func (a *API) webhookDeliveries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !webhookDeliveryStatuses[status] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be pending, delivering, retrying, delivered or dlq"})
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 200"})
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
	items, total, err := a.store.ListWebhookDeliveries(r.Context(), TenantFromContext(r.Context()),
		status, strings.TrimSpace(r.URL.Query().Get("webhook_id")), limit, cursor)
	if err != nil {
		writeError(w, err)
		return
	}
	if items == nil {
		items = []store.WebhookDelivery{}
	}
	w.Header().Set("X-Total-Count", intStr(total))
	if len(items) == limit && len(items) > 0 {
		last := items[len(items)-1]
		w.Header().Set("X-Next-Cursor", encodeDeliveryCursor(last.CreatedAt, last.DeliveryID))
	}
	writeJSON(w, http.StatusOK, items)
}

// webhookDeliveryByID handles GET /api/webhooks/deliveries/{id} and
// POST /api/webhooks/deliveries/{id}/retry.
func (a *API) webhookDeliveryByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/webhooks/deliveries/")
	retry := strings.HasSuffix(rest, "/retry")
	if retry {
		rest = strings.TrimSuffix(rest, "/retry")
	}
	if rest == "" || strings.Contains(rest, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "webhook delivery not found"})
		return
	}
	tenant := TenantFromContext(r.Context())
	if retry {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !requireWriteRole(w, r) {
			return
		}
		current, err := a.store.GetWebhookDelivery(r.Context(), tenant, rest)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "webhook delivery not found"})
				return
			}
			writeError(w, err)
			return
		}
		if current.Status == "delivered" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "delivered webhook cannot be retried"})
			return
		}
		updated, err := a.store.RetryWebhookDelivery(r.Context(), tenant, rest)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "webhook delivery cannot be retried"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "WEBHOOK_DELIVERY_RETRY",
			Details:  fmt.Sprintf("delivery_id=%s webhook_id=%s prior_status=%s tenant=%s", updated.DeliveryID, updated.WebhookID, current.Status, tenant),
		})
		writeJSON(w, http.StatusOK, updated)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	delivery, err := a.store.GetWebhookDelivery(r.Context(), tenant, rest)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "webhook delivery not found"})
			return
		}
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, delivery)
}

// webhookBackoff returns exponential backoff base*2^(attempt-1) capped at 1h.
func webhookBackoff(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		base = 5 * time.Second
	}
	if attempt < 1 {
		attempt = 1
	}
	delay := base
	for i := 1; i < attempt; i++ {
		if delay >= webhookMaxBackoff/2 {
			return webhookMaxBackoff
		}
		delay *= 2
	}
	if delay > webhookMaxBackoff {
		return webhookMaxBackoff
	}
	return delay
}

// ProcessNextWebhookDelivery claims and attempts one due durable delivery.
// Returns handled=false when no delivery is currently due.
func (a *API) ProcessNextWebhookDelivery(ctx context.Context) (bool, error) {
	claimed, err := a.store.ClaimDueWebhookDeliveries(ctx, 1)
	if err != nil {
		return false, err
	}
	if len(claimed) == 0 {
		return false, nil
	}
	d := claimed[0]
	finish := func(status string, httpStatus int, msg string, next *time.Time) error {
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return a.store.RecordWebhookDeliveryResult(ctx, d.DeliveryID, status, httpStatus, msg, next)
	}
	failure := func(httpStatus int, msg string) error {
		attempt := d.Attempts + 1
		if attempt >= webhookMaxAttempts {
			metrics.ObserveWebhook("dlq")
			slog.Warn("webhook delivery moved to DLQ", "delivery_id", d.DeliveryID, "webhook_id", d.WebhookID, "attempts", attempt, "error", msg)
			return finish("dlq", httpStatus, msg, nil)
		}
		next := time.Now().Add(webhookBackoff(a.cfg.WebhookRetryBase, attempt))
		metrics.ObserveWebhook("failed")
		slog.Warn("webhook delivery failed; retry scheduled", "delivery_id", d.DeliveryID, "webhook_id", d.WebhookID, "attempts", attempt, "next_attempt_at", next.UTC(), "error", msg)
		return finish("retrying", httpStatus, msg, &next)
	}

	wh, err := a.store.GetWebhookByID(ctx, d.WebhookID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return true, finish("dlq", 0, "webhook no longer exists", nil)
		}
		return true, failure(0, "load webhook: "+err.Error())
	}
	if !wh.Active {
		return true, finish("dlq", 0, "webhook is disabled", nil)
	}
	if err := validateWebhookURL(wh.URL); err != nil {
		return true, finish("dlq", 0, "webhook URL rejected: "+err.Error(), nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wh.URL, bytes.NewReader(d.Payload))
	if err != nil {
		return true, finish("dlq", 0, "build request: "+err.Error(), nil)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Janus-Event", d.EventType)
	req.Header.Set("X-Janus-Delivery-ID", d.DeliveryID)
	if d.EventID != "" {
		req.Header.Set("X-Janus-Event-ID", d.EventID)
	}
	if wh.SecretToken != "" {
		req.Header.Set("X-Janus-Token", wh.SecretToken)
		req.Header.Set("X-Janus-Signature", webhooksign.Sign(wh.SecretToken, d.Payload))
	}
	start := time.Now()
	client := netguard.NewSafeClient(webhookDeliveryTimeout)
	resp, err := client.Do(req)
	if err != nil {
		metrics.ObserveWebhookLatency(time.Since(start).Seconds())
		return true, failure(0, "request failed: "+err.Error())
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	metrics.ObserveWebhookLatency(time.Since(start).Seconds())
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return true, failure(resp.StatusCode, fmt.Sprintf("webhook returned status %d", resp.StatusCode))
	}
	metrics.ObserveWebhook("success")
	return true, finish("delivered", resp.StatusCode, "", nil)
}

func (a *API) drainWebhookDeliveries(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		handled, err := a.ProcessNextWebhookDelivery(ctx)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("webhook worker error", "error", err)
			}
			return
		}
		if !handled {
			return
		}
	}
}

// RunWebhookWorker drains durable webhook deliveries (including retries due
// after backoff) across replicas and prunes old terminal records.
func RunWebhookWorker(ctx context.Context, api *API, interval time.Duration) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	api.drainWebhookDeliveries(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			api.drainWebhookDeliveries(ctx)
			if err := api.store.PruneWebhookDeliveries(ctx, time.Now().Add(-webhookDeliveryRetention)); err != nil && ctx.Err() == nil {
				slog.Warn("prune webhook deliveries failed", "error", err)
			}
		}
	}
}
