package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestDeliveryListsCursorAndCountLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("deliveries-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("deliveries-other-%d", time.Now().UnixNano())
	routeID := tenant + "-route"
	otherRouteID := other + "-route"
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM notification_deliveries WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM notification_routes WHERE route_id IN ($1,$2)`, routeID, otherRouteID)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM webhook_deliveries WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, item := range []struct{ id, tenantID string }{{routeID, tenant}, {otherRouteID, other}} {
		if err := pg.InsertNotificationRoute(ctx, &NotificationRoute{
			RouteID: item.id, TenantID: item.tenantID, Name: "live-route", Channel: "slack",
			Target: "https://example.test/hook", Enabled: true,
		}); err != nil {
			t.Fatalf("insert route: %v", err)
		}
	}
	base := time.Date(2027, 2, 1, 10, 0, 0, 0, time.UTC)
	webhookSeed := []struct {
		id, tenantID, status string
		at                   time.Time
	}{
		{"w-1", tenant, "delivered", base},
		{"w-2", tenant, "dlq", base},
		{"w-3", tenant, "pending", base.Add(time.Second)},
		{"w-4", tenant, "dlq", base.Add(2 * time.Second)},
		{"w-other", other, "delivered", base},
	}
	for _, item := range webhookSeed {
		if err := pg.InsertWebhookDelivery(ctx, &WebhookDelivery{
			DeliveryID: item.id, WebhookID: "wh-live", TenantID: item.tenantID,
			EventType: "janus.finding.critical", Status: item.status,
		}); err != nil {
			t.Fatalf("insert webhook delivery %s: %v", item.id, err)
		}
		if _, err := pg.pool.Exec(ctx, `UPDATE webhook_deliveries SET created_at=$2 WHERE delivery_id=$1`, item.id, item.at); err != nil {
			t.Fatalf("set webhook timestamp %s: %v", item.id, err)
		}
	}
	page, total, err := pg.ListWebhookDeliveries(ctx, tenant, "", "", 2, nil)
	if err != nil || total != 4 || len(page) != 2 || page[0].DeliveryID != "w-4" || page[1].DeliveryID != "w-3" {
		t.Fatalf("webhook page 1 = %+v total=%d err=%v", page, total, err)
	}
	page, total, err = pg.ListWebhookDeliveries(ctx, tenant, "", "", 2, &DeliveryCursor{CreatedAt: page[1].CreatedAt, DeliveryID: page[1].DeliveryID})
	if err != nil || total != 4 || len(page) != 2 || page[0].DeliveryID != "w-2" || page[1].DeliveryID != "w-1" {
		t.Fatalf("webhook page 2 = %+v total=%d err=%v", page, total, err)
	}
	page, total, err = pg.ListWebhookDeliveries(ctx, tenant, "", "", 2, &DeliveryCursor{CreatedAt: page[1].CreatedAt, DeliveryID: page[1].DeliveryID})
	if err != nil || total != 4 || len(page) != 0 {
		t.Fatalf("webhook page 3 = %+v total=%d err=%v", page, total, err)
	}
	page, total, err = pg.ListWebhookDeliveries(ctx, tenant, "dlq", "", 1, nil)
	if err != nil || total != 2 || len(page) != 1 || page[0].DeliveryID != "w-4" {
		t.Fatalf("webhook dlq page 1 = %+v total=%d err=%v", page, total, err)
	}
	page, total, err = pg.ListWebhookDeliveries(ctx, tenant, "dlq", "", 1, &DeliveryCursor{CreatedAt: page[0].CreatedAt, DeliveryID: page[0].DeliveryID})
	if err != nil || total != 2 || len(page) != 1 || page[0].DeliveryID != "w-2" {
		t.Fatalf("webhook dlq page 2 = %+v total=%d err=%v", page, total, err)
	}
	page, total, err = pg.ListWebhookDeliveries(ctx, other, "", "", 10, nil)
	if err != nil || total != 1 || len(page) != 1 || page[0].DeliveryID != "w-other" {
		t.Fatalf("other webhook deliveries = %+v total=%d err=%v", page, total, err)
	}

	notifSeed := []struct {
		id, tenantID, route string
		at                  time.Time
	}{
		{"n-1", tenant, routeID, base},
		{"n-2", tenant, routeID, base},
		{"n-3", tenant, routeID, base.Add(time.Second)},
		{"n-other", other, otherRouteID, base},
	}
	for _, item := range notifSeed {
		if err := pg.InsertNotificationDelivery(ctx, &NotificationDelivery{
			DeliveryID: item.id, RouteID: item.route, TenantID: item.tenantID,
			FindingID: "f-" + item.id, Channel: "slack", Severity: 5, Subject: "live", Status: "pending",
		}); err != nil {
			t.Fatalf("insert notification delivery %s: %v", item.id, err)
		}
		if _, err := pg.pool.Exec(ctx, `UPDATE notification_deliveries SET created_at=$2 WHERE delivery_id=$1`, item.id, item.at); err != nil {
			t.Fatalf("set notification timestamp %s: %v", item.id, err)
		}
	}
	notifPage, notifTotal, err := pg.ListNotificationDeliveries(ctx, tenant, routeID, 2, nil)
	if err != nil || notifTotal != 3 || len(notifPage) != 2 || notifPage[0].DeliveryID != "n-3" || notifPage[1].DeliveryID != "n-2" {
		t.Fatalf("notification page 1 = %+v total=%d err=%v", notifPage, notifTotal, err)
	}
	notifPage, notifTotal, err = pg.ListNotificationDeliveries(ctx, tenant, routeID, 2, &DeliveryCursor{CreatedAt: notifPage[1].CreatedAt, DeliveryID: notifPage[1].DeliveryID})
	if err != nil || notifTotal != 3 || len(notifPage) != 1 || notifPage[0].DeliveryID != "n-1" {
		t.Fatalf("notification page 2 = %+v total=%d err=%v", notifPage, notifTotal, err)
	}
	notifPage, notifTotal, err = pg.ListNotificationDeliveries(ctx, other, otherRouteID, 10, nil)
	if err != nil || notifTotal != 1 || len(notifPage) != 1 || notifPage[0].DeliveryID != "n-other" {
		t.Fatalf("other notification deliveries = %+v total=%d err=%v", notifPage, notifTotal, err)
	}
	notifPage, notifTotal, err = pg.ListNotificationDeliveries(ctx, tenant, routeID+"-missing", 10, nil)
	if err != nil || notifTotal != 0 || len(notifPage) != 0 {
		t.Fatalf("filtered notification deliveries = %+v total=%d err=%v", notifPage, notifTotal, err)
	}
}
