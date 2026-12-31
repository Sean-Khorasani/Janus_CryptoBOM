package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type memoryTicketStore struct {
	store.Store
	mu      sync.Mutex
	tickets map[string]memTicket
}

type memTicket struct {
	user, role, tenant string
	expires            time.Time
}

func (m *memoryTicketStore) IssueWSTicket(_ context.Context, id, user, role, tenant string, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tickets == nil {
		m.tickets = make(map[string]memTicket)
	}
	m.tickets[id] = memTicket{user: user, role: role, tenant: tenant, expires: expires}
	return nil
}

func (m *memoryTicketStore) ConsumeWSTicket(_ context.Context, id string, now time.Time) (string, string, string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tickets[id]
	if !ok {
		return "", "", "", false, nil
	}
	delete(m.tickets, id)
	if now.After(t.expires) {
		return "", "", "", false, nil
	}
	return t.user, t.role, t.tenant, true, nil
}

func TestWSTicketsIssuedThroughStoreAndSingleUse(t *testing.T) {
	st := &memoryTicketStore{}
	api := &API{store: st, wsHub: ws.New()}

	req := httptest.NewRequest(http.MethodPost, "/api/ws/ticket", nil)
	ctx := context.WithValue(req.Context(), UserContextKey, "admin")
	ctx = context.WithValue(ctx, RoleContextKey, "admin")
	ctx = context.WithValue(ctx, TenantContextKey, "default")
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	api.wsTicketIssue(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("issue status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	var out struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatalf("decode issue response: %v", err)
	}
	if out.Ticket == "" || out.ExpiresIn != int(wsTicketTTL.Seconds()) {
		t.Fatalf("unexpected ticket response: %+v", out)
	}

	// First redemption succeeds at the ticket check, then hands off to the hub
	// (which rejects the non-upgrade request with 400 — proving the ticket was
	// accepted). A replay must be rejected with 401.
	wsReq := httptest.NewRequest(http.MethodGet, "/api/ws?ticket="+out.Ticket, nil)
	wsRec := httptest.NewRecorder()
	api.serveWS(wsRec, wsReq)
	if wsRec.Code != http.StatusBadRequest {
		t.Fatalf("first redeem status = %d, want 400 from hub", wsRec.Code)
	}
	replay := httptest.NewRequest(http.MethodGet, "/api/ws?ticket="+out.Ticket, nil)
	replayRec := httptest.NewRecorder()
	api.serveWS(replayRec, replay)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("replay status = %d, want 401", replayRec.Code)
	}
}

func TestWSTicketExpiryAndEmptyRejected(t *testing.T) {
	st := &memoryTicketStore{}
	api := &API{store: st, wsHub: ws.New()}
	req := httptest.NewRequest(http.MethodPost, "/api/ws/ticket", nil)
	ctx := context.WithValue(req.Context(), UserContextKey, "admin")
	ctx = context.WithValue(ctx, RoleContextKey, "admin")
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	api.wsTicketIssue(rec, req)
	var out struct {
		Ticket string `json:"ticket"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Expire the stored ticket manually.
	st.mu.Lock()
	for id, tkt := range st.tickets {
		tkt.expires = time.Now().Add(-time.Second)
		st.tickets[id] = tkt
	}
	st.mu.Unlock()

	wsReq := httptest.NewRequest(http.MethodGet, "/api/ws?ticket="+out.Ticket, nil)
	wsRec := httptest.NewRecorder()
	api.serveWS(wsRec, wsReq)
	if wsRec.Code != http.StatusUnauthorized {
		t.Fatalf("expired ticket status = %d, want 401", wsRec.Code)
	}
	empty := httptest.NewRequest(http.MethodGet, "/api/ws", nil)
	emptyRec := httptest.NewRecorder()
	api.serveWS(emptyRec, empty)
	if emptyRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing ticket status = %d, want 401", emptyRec.Code)
	}
}
