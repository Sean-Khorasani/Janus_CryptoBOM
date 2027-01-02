package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/webhooksign"
)

type webhookMockStore struct {
	handlerMockStore
	mu         sync.Mutex
	webhooks   map[string]*store.Webhook
	deliveries map[string]*store.WebhookDelivery
	order      []string
	audits     []store.AuditLog
	seq        int
}

func newWebhookMockStore() *webhookMockStore {
	return &webhookMockStore{
		webhooks:   map[string]*store.Webhook{},
		deliveries: map[string]*store.WebhookDelivery{},
	}
}

func (m *webhookMockStore) addWebhook(w *store.Webhook) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *w
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now()
	}
	m.webhooks[c.WebhookID] = &c
}

func copyWebhook(w *store.Webhook) *store.Webhook {
	if w == nil {
		return nil
	}
	c := *w
	return &c
}

func copyDelivery(d *store.WebhookDelivery, withPayload bool) *store.WebhookDelivery {
	if d == nil {
		return nil
	}
	c := *d
	if withPayload && len(d.Payload) > 0 {
		c.Payload = append(json.RawMessage(nil), d.Payload...)
	} else if !withPayload {
		c.Payload = nil
	}
	return &c
}

func (m *webhookMockStore) GetWebhooks(_ context.Context, tenantID string) ([]store.Webhook, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tenantID == "" {
		tenantID = "default"
	}
	out := []store.Webhook{}
	for _, w := range m.webhooks {
		if w.TenantID == tenantID {
			out = append(out, *copyWebhook(w))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *webhookMockStore) GetWebhookByID(_ context.Context, webhookID string) (*store.Webhook, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.webhooks[webhookID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return copyWebhook(w), nil
}

func (m *webhookMockStore) InsertWebhook(_ context.Context, wh *store.Webhook) error {
	m.addWebhook(wh)
	return nil
}

func (m *webhookMockStore) DeleteWebhook(_ context.Context, webhookID, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if w, ok := m.webhooks[webhookID]; ok && w.TenantID == tenantID {
		delete(m.webhooks, webhookID)
	}
	return nil
}

func (m *webhookMockStore) InsertWebhookDelivery(_ context.Context, d *store.WebhookDelivery) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *copyDelivery(d, true)
	if c.DeliveryID == "" {
		c.DeliveryID = "whd-" + c.WebhookID + "-" + intStr(int64(len(m.order)+1))
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	if c.Status == "" {
		c.Status = "pending"
	}
	m.seq++
	c.CreatedAt = time.Now().Add(time.Duration(m.seq) * time.Millisecond)
	c.UpdatedAt = c.CreatedAt
	d.DeliveryID = c.DeliveryID
	d.CreatedAt = c.CreatedAt
	d.UpdatedAt = c.UpdatedAt
	m.deliveries[c.DeliveryID] = &c
	m.order = append(m.order, c.DeliveryID)
	return nil
}

func (m *webhookMockStore) GetWebhookDelivery(_ context.Context, tenantID, deliveryID string) (*store.WebhookDelivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deliveries[deliveryID]
	if !ok || d.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	return copyDelivery(d, true), nil
}

func (m *webhookMockStore) ListWebhookDeliveries(_ context.Context, tenantID, status, webhookID string, limit int, cursor *store.DeliveryCursor) ([]store.WebhookDelivery, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tenantID == "" {
		tenantID = "default"
	}
	var out []store.WebhookDelivery
	for _, id := range m.order {
		d := m.deliveries[id]
		if d.TenantID != tenantID {
			continue
		}
		if status != "" && d.Status != status {
			continue
		}
		if webhookID != "" && d.WebhookID != webhookID {
			continue
		}
		out = append(out, *copyDelivery(d, false))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].DeliveryID > out[j].DeliveryID
	})
	total := int64(len(out))
	if cursor != nil {
		next := make([]store.WebhookDelivery, 0, len(out))
		for _, d := range out {
			if d.CreatedAt.Before(cursor.CreatedAt) ||
				(d.CreatedAt.Equal(cursor.CreatedAt) && d.DeliveryID < cursor.DeliveryID) {
				next = append(next, d)
			}
		}
		out = next
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, total, nil
}

func (m *webhookMockStore) ClaimDueWebhookDeliveries(_ context.Context, limit int) ([]store.WebhookDelivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	var out []store.WebhookDelivery
	for _, id := range m.order {
		if len(out) >= limit {
			break
		}
		d := m.deliveries[id]
		if d.Status != "pending" && d.Status != "retrying" {
			continue
		}
		if d.NextAttemptAt != nil && d.NextAttemptAt.After(now) {
			continue
		}
		d.Status = "delivering"
		d.UpdatedAt = now
		out = append(out, *copyDelivery(d, true))
	}
	return out, nil
}

func (m *webhookMockStore) RecordWebhookDeliveryResult(_ context.Context, deliveryID, status string, httpStatus int, errMsg string, nextAttemptAt *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deliveries[deliveryID]
	if !ok {
		return pgx.ErrNoRows
	}
	d.Status = status
	if status == "delivered" || status == "retrying" || status == "dlq" {
		d.Attempts++
	}
	d.LastHTTPStatus = httpStatus
	d.LastError = errMsg
	d.NextAttemptAt = nextAttemptAt
	now := time.Now()
	d.UpdatedAt = now
	if status == "delivered" {
		d.DeliveredAt = &now
	}
	return nil
}

func (m *webhookMockStore) RetryWebhookDelivery(_ context.Context, tenantID, deliveryID string) (*store.WebhookDelivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deliveries[deliveryID]
	if !ok || d.TenantID != tenantID || d.Status == "delivered" {
		return nil, pgx.ErrNoRows
	}
	now := time.Now()
	d.Status = "pending"
	d.Attempts = 0
	d.LastHTTPStatus = 0
	d.LastError = ""
	d.NextAttemptAt = &now
	d.DeliveredAt = nil
	d.UpdatedAt = now
	return copyDelivery(d, true), nil
}

func (m *webhookMockStore) PruneWebhookDeliveries(_ context.Context, before time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, d := range m.deliveries {
		if (d.Status == "delivered" || d.Status == "dlq") && d.UpdatedAt.Before(before) {
			delete(m.deliveries, id)
		}
	}
	return nil
}

func (m *webhookMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, *al)
	return nil
}

func (m *webhookMockStore) getDelivery(id string) *store.WebhookDelivery {
	m.mu.Lock()
	defer m.mu.Unlock()
	return copyDelivery(m.deliveries[id], true)
}

func (m *webhookMockStore) setDue(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	past := time.Now().Add(-time.Second)
	m.deliveries[id].NextAttemptAt = &past
}

func TestWebhookEventCatalog(t *testing.T) {
	api := &API{store: newWebhookMockStore()}
	rec := httptest.NewRecorder()
	api.webhookEvents(rec, httptest.NewRequest(http.MethodGet, "/api/webhooks/events", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	if rec.Code != http.StatusOK {
		t.Fatalf("catalog: %d %s", rec.Code, rec.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	events, _ := doc["events"].([]any)
	names := map[string]bool{}
	for _, raw := range events {
		if evt, ok := raw.(map[string]any); ok {
			if name, _ := evt["event_type"].(string); name != "" {
				names[name] = true
			}
		}
	}
	if !names["janus.finding.critical"] || !names["janus.webhook.test"] {
		t.Fatalf("event catalog missing types: %v", names)
	}
	signing, _ := doc["signing"].(map[string]any)
	if signing["header"] != "X-Janus-Signature" || signing["algorithm"] != "HMAC-SHA256" {
		t.Fatalf("signing metadata = %v", signing)
	}
	delivery, _ := doc["delivery"].(map[string]any)
	if delivery["max_attempts"] != float64(webhookMaxAttempts) || delivery["dlq_status"] != "dlq" {
		t.Fatalf("delivery metadata = %v", delivery)
	}
	rec = httptest.NewRecorder()
	api.webhookEvents(rec, httptest.NewRequest(http.MethodPost, "/api/webhooks/events", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST catalog = %d, want 405", rec.Code)
	}
}

func TestWebhookTestEndpointAndTenantScoping(t *testing.T) {
	st := newWebhookMockStore()
	st.addWebhook(&store.Webhook{WebhookID: "wh-acme", TenantID: "acme", URL: "https://hooks.example.test/janus", SecretToken: "s3cr3t", Active: true})
	st.addWebhook(&store.Webhook{WebhookID: "wh-beta", TenantID: "beta", URL: "https://hooks.example.test/beta", Active: true})
	st.addWebhook(&store.Webhook{WebhookID: "wh-off", TenantID: "acme", URL: "https://hooks.example.test/off", Active: false})
	api := &API{store: st}

	rec := httptest.NewRecorder()
	api.webhookTest(rec, iamCtxRequest(http.MethodPost, "/api/webhooks/test", `{"webhook_id":"wh-acme"}`, "vic", "viewer", "acme"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer test send: %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.webhookTest(rec, iamCtxRequest(http.MethodGet, "/api/webhooks/test", "", "alice", "operator", "acme"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET test send: %d, want 405", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.webhookTest(rec, iamCtxRequest(http.MethodPost, "/api/webhooks/test", `{"webhook_id":"wh-beta"}`, "alice", "operator", "acme"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant test send: %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.webhookTest(rec, iamCtxRequest(http.MethodPost, "/api/webhooks/test", `{"webhook_id":"wh-off"}`, "alice", "operator", "acme"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("inactive test send: %d, want 409", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.webhookTest(rec, iamCtxRequest(http.MethodPost, "/api/webhooks/test", `{"webhook_id":"wh-acme"}`, "alice", "operator", "acme"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("test send: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		DeliveryID string `json:"delivery_id"`
		WebhookID  string `json:"webhook_id"`
		EventType  string `json:"event_type"`
		EventID    string `json:"event_id"`
		Status     string `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.DeliveryID == "" || resp.WebhookID != "wh-acme" || resp.EventType != "janus.webhook.test" ||
		resp.EventID == "" || resp.Status != "pending" {
		t.Fatalf("test response = %+v", resp)
	}
	d := st.getDelivery(resp.DeliveryID)
	if d == nil || d.TenantID != "acme" || d.WebhookID != "wh-acme" || d.Status != "pending" ||
		!strings.Contains(string(d.Payload), "janus.webhook.test") {
		t.Fatalf("stored delivery = %+v", d)
	}
	foundAudit := false
	for _, al := range st.audits {
		if al.Action == "WEBHOOK_TEST_SEND" && al.TenantID == "acme" && al.Username == "alice" &&
			strings.Contains(al.Details, resp.DeliveryID) {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("missing WEBHOOK_TEST_SEND audit: %+v", st.audits)
	}
}

func TestWebhookDeliveriesListDetailRetry(t *testing.T) {
	st := newWebhookMockStore()
	now := time.Now()
	for _, d := range []*store.WebhookDelivery{
		{DeliveryID: "d-delivered", WebhookID: "wh1", TenantID: "acme", EventType: "janus.finding.critical", EventID: "f1", Payload: json.RawMessage(`{"event_type":"janus.finding.critical"}`), Status: "delivered", Attempts: 1, NextAttemptAt: &now, DeliveredAt: &now},
		{DeliveryID: "d-dlq", WebhookID: "wh1", TenantID: "acme", EventType: "janus.finding.critical", EventID: "f2", Payload: json.RawMessage(`{"event_type":"janus.finding.critical"}`), Status: "dlq", Attempts: 5, LastError: "status 500", NextAttemptAt: &now},
		{DeliveryID: "d-pending", WebhookID: "wh1", TenantID: "acme", EventType: "janus.webhook.test", EventID: "f3", Payload: json.RawMessage(`{"event_type":"janus.webhook.test"}`), Status: "pending", NextAttemptAt: &now},
		{DeliveryID: "d-beta", WebhookID: "wh2", TenantID: "beta", EventType: "janus.finding.critical", EventID: "f4", Payload: json.RawMessage(`{}`), Status: "pending", NextAttemptAt: &now},
	} {
		if err := st.InsertWebhookDelivery(context.Background(), d); err != nil {
			t.Fatal(err)
		}
	}
	api := &API{store: st}

	// List with tenant scoping, status filter, header count and validation.
	rec := httptest.NewRecorder()
	api.webhookDeliveries(rec, httptest.NewRequest(http.MethodGet, "/api/webhooks/deliveries?limit=10", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "3" {
		t.Fatalf("list acme: rc=%d total=%q body=%s", rec.Code, rec.Header().Get("X-Total-Count"), rec.Body.String())
	}
	var list []store.WebhookDelivery
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 3 {
		t.Fatalf("list payload = %+v err=%v", list, err)
	}
	for _, item := range list {
		if item.TenantID != "acme" {
			t.Fatalf("cross-tenant item in list: %+v", item)
		}
	}
	rec = httptest.NewRecorder()
	api.webhookDeliveries(rec, httptest.NewRequest(http.MethodGet, "/api/webhooks/deliveries?status=dlq", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" || !strings.Contains(rec.Body.String(), "d-dlq") {
		t.Fatalf("status filter: rc=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, bad := range []string{"/api/webhooks/deliveries?status=bogus", "/api/webhooks/deliveries?limit=999", "/api/webhooks/deliveries?limit=x"} {
		rec = httptest.NewRecorder()
		api.webhookDeliveries(rec, httptest.NewRequest(http.MethodGet, bad, nil).WithContext(complianceCtx("viewer", "v", "acme")))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d, want 400", bad, rec.Code)
		}
	}

	// Detail includes payload and tenant scoping.
	rec = httptest.NewRecorder()
	api.webhookDeliveryByID(rec, httptest.NewRequest(http.MethodGet, "/api/webhooks/deliveries/d-dlq", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "janus.finding.critical") {
		t.Fatalf("detail: rc=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.webhookDeliveryByID(rec, httptest.NewRequest(http.MethodGet, "/api/webhooks/deliveries/d-beta", nil).WithContext(complianceCtx("viewer", "v", "acme")))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant detail: got %d, want 404", rec.Code)
	}

	// Retry guards and redrive.
	rec = httptest.NewRecorder()
	api.webhookDeliveryByID(rec, iamCtxRequest(http.MethodPost, "/api/webhooks/deliveries/d-dlq/retry", "", "vic", "viewer", "acme"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer retry: %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.webhookDeliveryByID(rec, iamCtxRequest(http.MethodGet, "/api/webhooks/deliveries/d-dlq/retry", "", "alice", "operator", "acme"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET retry: %d, want 405", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.webhookDeliveryByID(rec, iamCtxRequest(http.MethodPost, "/api/webhooks/deliveries/d-beta/retry", "", "bob", "operator", "acme"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant retry: %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.webhookDeliveryByID(rec, iamCtxRequest(http.MethodPost, "/api/webhooks/deliveries/d-delivered/retry", "", "alice", "operator", "acme"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("delivered retry: %d, want 409", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.webhookDeliveryByID(rec, iamCtxRequest(http.MethodPost, "/api/webhooks/deliveries/d-dlq/retry", "", "alice", "operator", "acme"))
	if rec.Code != http.StatusOK {
		t.Fatalf("retry dlq: %d %s", rec.Code, rec.Body.String())
	}
	var retried store.WebhookDelivery
	if err := json.Unmarshal(rec.Body.Bytes(), &retried); err != nil {
		t.Fatal(err)
	}
	if retried.Status != "pending" || retried.Attempts != 0 || retried.LastError != "" || retried.DeliveredAt != nil {
		t.Fatalf("retried delivery = %+v", retried)
	}
	foundAudit := false
	for _, al := range st.audits {
		if al.Action == "WEBHOOK_DELIVERY_RETRY" && al.TenantID == "acme" && al.Username == "alice" &&
			strings.Contains(al.Details, "delivery_id=d-dlq") {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("missing retry audit: %+v", st.audits)
	}
}

func TestWebhookBackoff(t *testing.T) {
	if got := webhookBackoff(5*time.Second, 1); got != 5*time.Second {
		t.Fatalf("attempt 1 = %v", got)
	}
	if got := webhookBackoff(5*time.Second, 3); got != 20*time.Second {
		t.Fatalf("attempt 3 = %v", got)
	}
	if got := webhookBackoff(5*time.Second, 20); got != time.Hour {
		t.Fatalf("cap = %v", got)
	}
	if got := webhookBackoff(0, 1); got != 5*time.Second {
		t.Fatalf("default base = %v", got)
	}
}

func TestProcessNextWebhookDeliverySignedSuccessRetryAndDLQ(t *testing.T) {
	var mu sync.Mutex
	serverStatus := http.StatusOK
	var gotHeaders http.Header
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		serverStatusNow := serverStatus
		gotHeaders = r.Header.Clone()
		gotBody = body
		mu.Unlock()
		w.WriteHeader(serverStatusNow)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	st := newWebhookMockStore()
	st.addWebhook(&store.Webhook{WebhookID: "wh1", TenantID: "acme", URL: srv.URL + "/hook", SecretToken: "s3cr3t", Active: true})
	api := &API{store: st, cfg: config.Config{WebhookRetryBase: 2 * time.Second}}
	ctx := context.Background()
	payload := json.RawMessage(`{"event_type":"janus.finding.critical","finding":{"finding_id":"f-1"}}`)
	d1 := &store.WebhookDelivery{DeliveryID: "d1", WebhookID: "wh1", TenantID: "acme", EventType: "janus.finding.critical", EventID: "f-1", Payload: payload, Status: "pending", NextAttemptAt: webhookTimePtr(time.Now().Add(-time.Second))}
	if err := st.InsertWebhookDelivery(ctx, d1); err != nil {
		t.Fatal(err)
	}
	handled, err := api.ProcessNextWebhookDelivery(ctx)
	if err != nil || !handled {
		t.Fatalf("success process: handled=%v err=%v", handled, err)
	}
	done := st.getDelivery("d1")
	if done.Status != "delivered" || done.Attempts != 1 || done.LastHTTPStatus != 200 || done.DeliveredAt == nil {
		t.Fatalf("delivered record = %+v", done)
	}
	mu.Lock()
	if gotHeaders.Get("X-Janus-Event") != "janus.finding.critical" ||
		gotHeaders.Get("X-Janus-Delivery-ID") != "d1" ||
		gotHeaders.Get("X-Janus-Event-ID") != "f-1" ||
		gotHeaders.Get("X-Janus-Token") != "s3cr3t" ||
		gotHeaders.Get("X-Janus-Signature") != webhooksign.Sign("s3cr3t", payload) ||
		string(gotBody) != string(payload) {
		t.Fatalf("request headers/body mismatch: headers=%v body=%s", gotHeaders, gotBody)
	}
	serverStatus = http.StatusInternalServerError
	mu.Unlock()

	// Five failed attempts transition retrying (with future backoff) then DLQ.
	d2 := &store.WebhookDelivery{DeliveryID: "d2", WebhookID: "wh1", TenantID: "acme", EventType: "janus.finding.critical", EventID: "f-2", Payload: payload, Status: "pending", NextAttemptAt: webhookTimePtr(time.Now().Add(-time.Second))}
	if err := st.InsertWebhookDelivery(ctx, d2); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= webhookMaxAttempts; attempt++ {
		if attempt > 1 {
			st.setDue("d2")
		}
		handled, err = api.ProcessNextWebhookDelivery(ctx)
		if err != nil || !handled {
			t.Fatalf("failure attempt %d: handled=%v err=%v", attempt, handled, err)
		}
		cur := st.getDelivery("d2")
		if cur.Attempts != attempt || cur.LastHTTPStatus != 500 || !strings.Contains(cur.LastError, "500") {
			t.Fatalf("attempt %d record = %+v", attempt, cur)
		}
		if attempt < webhookMaxAttempts {
			if cur.Status != "retrying" || cur.NextAttemptAt == nil || !cur.NextAttemptAt.After(time.Now()) {
				t.Fatalf("attempt %d expected retrying with future next_attempt_at: %+v", attempt, cur)
			}
		} else if cur.Status != "dlq" || cur.NextAttemptAt != nil {
			t.Fatalf("final failure expected dlq: %+v", cur)
		}
	}
	if handled, err = api.ProcessNextWebhookDelivery(ctx); err != nil || handled {
		t.Fatalf("empty queue: handled=%v err=%v", handled, err)
	}

	// Deleted and disabled webhooks move directly to DLQ on claim.
	d3 := &store.WebhookDelivery{DeliveryID: "d3", WebhookID: "missing", TenantID: "acme", EventType: "janus.webhook.test", Payload: json.RawMessage(`{}`), Status: "pending", NextAttemptAt: webhookTimePtr(time.Now().Add(-time.Second))}
	if err := st.InsertWebhookDelivery(ctx, d3); err != nil {
		t.Fatal(err)
	}
	handled, err = api.ProcessNextWebhookDelivery(ctx)
	if err != nil || !handled {
		t.Fatalf("missing webhook: handled=%v err=%v", handled, err)
	}
	if cur := st.getDelivery("d3"); cur.Status != "dlq" || !strings.Contains(cur.LastError, "no longer exists") {
		t.Fatalf("missing webhook delivery = %+v", cur)
	}
	st.addWebhook(&store.Webhook{WebhookID: "off", TenantID: "acme", URL: srv.URL + "/hook", Active: false})
	d4 := &store.WebhookDelivery{DeliveryID: "d4", WebhookID: "off", TenantID: "acme", EventType: "janus.webhook.test", Payload: json.RawMessage(`{}`), Status: "pending", NextAttemptAt: webhookTimePtr(time.Now().Add(-time.Second))}
	if err := st.InsertWebhookDelivery(ctx, d4); err != nil {
		t.Fatal(err)
	}
	handled, err = api.ProcessNextWebhookDelivery(ctx)
	if err != nil || !handled {
		t.Fatalf("disabled webhook: handled=%v err=%v", handled, err)
	}
	if cur := st.getDelivery("d4"); cur.Status != "dlq" || !strings.Contains(cur.LastError, "disabled") {
		t.Fatalf("disabled webhook delivery = %+v", cur)
	}
}

func TestRunWebhookWorkerDrainsAndStops(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	st := newWebhookMockStore()
	st.addWebhook(&store.Webhook{WebhookID: "wh1", TenantID: "acme", URL: srv.URL, Active: true})
	now := time.Now()
	d := &store.WebhookDelivery{DeliveryID: "dw", WebhookID: "wh1", TenantID: "acme", EventType: "janus.webhook.test", Payload: json.RawMessage(`{"event_type":"janus.webhook.test"}`), Status: "pending", NextAttemptAt: &now}
	if err := st.InsertWebhookDelivery(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	api := &API{store: st, cfg: config.Config{WebhookRetryBase: time.Second}}
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	go func() {
		RunWebhookWorker(ctx, api, 10*time.Millisecond)
		close(exited)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cur := st.getDelivery("dw"); cur != nil && cur.Status == "delivered" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("webhook worker did not stop")
	}
	if cur := st.getDelivery("dw"); cur.Status != "delivered" {
		t.Fatalf("worker delivery = %+v", cur)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 1 {
		t.Fatalf("webhook hits = %d, want 1", hits)
	}
}

func webhookTimePtr(t time.Time) *time.Time { return &t }
