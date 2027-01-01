package ws

import (
	"net"
	"sync"
	"testing"
	"time"
)

// TestPublisherAndApplyRemote verifies locally originated events are published
// once to the cross-replica bus, while remote replays reach local clients without
// re-publishing (preventing broadcast loops across replicas).
func TestPublisherAndApplyRemote(t *testing.T) {
	h := New()
	type published struct {
		tenant, typ string
	}
	var mu sync.Mutex
	var events []published
	h.SetPublisher(func(tenant, typ string, _ any) {
		mu.Lock()
		events = append(events, published{tenant: tenant, typ: typ})
		mu.Unlock()
	})

	mk := func(tenant string) (chan struct{}, *wsConn) {
		c, s := net.Pipe()
		wc := &wsConn{conn: s, tenant: tenant, done: make(chan struct{})}
		got := make(chan struct{}, 4)
		go func() {
			buf := make([]byte, 4096)
			for {
				if _, err := c.Read(buf); err != nil {
					return
				}
				got <- struct{}{}
			}
		}()
		h.register <- wc
		return got, wc
	}
	acmeGot, acme := mk("acme")
	globexGot, globex := mk("globex")
	deadline := time.Now().Add(time.Second)
	for h.ClientCount() < 2 && time.Now().Before(deadline) {
	}
	if h.ClientCount() != 2 {
		t.Fatalf("ClientCount = %d, want 2", h.ClientCount())
	}

	waitGot := func(ch chan struct{}) bool {
		select {
		case <-ch:
			return true
		case <-time.After(300 * time.Millisecond):
			return false
		}
	}

	h.BroadcastTenant("acme", "finding_status", map[string]string{"id": "f1"})
	if !waitGot(acmeGot) {
		t.Fatal("acme client missed local event")
	}
	if waitGot(globexGot) {
		t.Fatal("globex client received acme event")
	}
	mu.Lock()
	if len(events) != 1 || events[0].tenant != "acme" || events[0].typ != "finding_status" {
		t.Fatalf("published events = %+v", events)
	}
	mu.Unlock()

	// Remote replay reaches matching local clients but must not publish again.
	h.ApplyRemote("acme", "telemetry_update", map[string]string{"host_uuid": "h1"})
	if !waitGot(acmeGot) {
		t.Fatal("acme client missed remote replay")
	}
	if waitGot(globexGot) {
		t.Fatal("globex client received remote acme event")
	}
	mu.Lock()
	if len(events) != 1 {
		t.Fatalf("ApplyRemote re-published event: %+v", events)
	}
	mu.Unlock()
	// Fleet-wide Broadcast (empty tenant) reaches every tenant and publishes once.
	h.Broadcast("policy_switched", map[string]string{"version": "v2"})
	if !waitGot(acmeGot) || !waitGot(globexGot) {
		t.Fatal("fleet-wide broadcast missed a client")
	}
	mu.Lock()
	if len(events) != 2 || events[1].tenant != "" || events[1].typ != "policy_switched" {
		t.Fatalf("published events after Broadcast = %+v", events)
	}
	mu.Unlock()

	h.unregister <- acme
	h.unregister <- globex
}
