package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestCaseCommentAlertContentAndDispatch(t *testing.T) {
	c := store.SOCCase{CaseID: "case-1", TenantID: "tenant-a", Title: "Rotate cert", Priority: "high", Status: "in_progress"}
	mention := CaseCommentAlert(c, "comment-1", "bob", "mention", "alice", "Please review @bob")
	if mention.Severity != 4 || mention.PolicyRule != "CASE-MENTION" || mention.FindingID != "case-comment:case-1:comment-1:bob" || mention.HostUUID != "case:case-1" {
		t.Fatalf("mention alert = %+v", mention)
	}
	if mention.Title != "SOC case mention: Rotate cert" ||
		!strings.Contains(mention.Description, "alice mentioned bob") ||
		!strings.Contains(mention.Description, "status in_progress") ||
		!strings.Contains(mention.Description, "Please review @bob") {
		t.Fatalf("mention alert content = %+v", mention)
	}
	longBody := strings.Repeat("x", 350)
	watch := CaseCommentAlert(c, "comment-1", "carol", "watch", "alice", longBody)
	if watch.PolicyRule != "CASE-WATCH" || watch.Title != "SOC case comment: Rotate cert" ||
		watch.FindingID != "case-comment:case-1:comment-1:carol" ||
		!strings.Contains(watch.Description, "commented on watched case Rotate cert") ||
		!strings.Contains(watch.Description, strings.Repeat("x", 300)+"...") ||
		strings.Contains(watch.Description, strings.Repeat("x", 301)) {
		t.Fatalf("watch alert content = %+v", watch)
	}

	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st := newMemRouteStore()
	st.routes["route-a"] = store.NotificationRoute{
		RouteID: "route-a", TenantID: "tenant-a", Name: "webhook-a", Channel: "webhook",
		Target: srv.URL, MinSeverity: 1, Enabled: true,
	}
	st.routes["route-b"] = store.NotificationRoute{
		RouteID: "route-b", TenantID: "tenant-b", Name: "webhook-b", Channel: "webhook",
		Target: srv.URL, MinSeverity: 1, Enabled: true,
	}
	recipients := map[string]string{"carol": "watch", "bob": "mention", "erin": "watch"}
	sent := DispatchCaseCommentAlerts(context.Background(), st, "tenant-a", c, "comment-1", "alice", "Please review", recipients, srv.Client(), nil)
	if len(sent) != 3 || sent[0] != "bob" || sent[1] != "carol" || sent[2] != "erin" {
		t.Fatalf("sent recipients = %v", sent)
	}
	for _, tc := range []struct {
		recipient, rule, title string
	}{
		{"bob", "CASE-MENTION", "SOC case mention: Rotate cert"},
		{"carol", "CASE-WATCH", "SOC case comment: Rotate cert"},
		{"erin", "CASE-WATCH", "SOC case comment: Rotate cert"},
	} {
		if _, ok := st.deliveriesByFinding("case-comment:case-1:comment-1:"+tc.recipient, tc.rule); !ok {
			t.Fatalf("missing delivery for %s", tc.recipient)
		}
	}
	mu.Lock()
	gotBodies := append([]string(nil), bodies...)
	mu.Unlock()
	if len(gotBodies) != 3 {
		t.Fatalf("webhook deliveries = %d, want 3", len(gotBodies))
	}
	first := gotBodies[0]
	if !strings.Contains(first, `"policy_rule":"CASE-MENTION"`) || !strings.Contains(first, `"title":"SOC case mention: Rotate cert"`) {
		t.Fatalf("first delivery body = %s", first)
	}
	if got := DispatchCaseCommentAlerts(context.Background(), st, "tenant-a", c, "comment-1", "alice", "none", nil, srv.Client(), nil); len(got) != 0 {
		t.Fatalf("empty recipients sent = %v", got)
	}
}

func (m *memRouteStore) deliveriesByFinding(findingID, rule string) (store.NotificationDelivery, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.deliveries {
		if d.FindingID != findingID {
			continue
		}
		var alert Alert
		if json.Unmarshal(d.Payload, &alert) == nil && alert.PolicyRule == rule {
			return *d, true
		}
	}
	return store.NotificationDelivery{}, false
}
