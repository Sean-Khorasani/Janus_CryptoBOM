package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// EventMessage is the cross-replica WebSocket event envelope carried over
// PostgreSQL NOTIFY. Origin identifies the publishing replica so it can skip its
// own notification (it already delivered the event locally).
type EventMessage struct {
	Origin string          `json:"origin"`
	Tenant string          `json:"tenant,omitempty"`
	Type   string          `json:"type"`
	Data   json.RawMessage `json:"data,omitempty"`
}

// NotifyEvent publishes a real-time event to all replicas via PostgreSQL NOTIFY.
// NOTIFY payloads are bounded (~8000 bytes); oversized events are rejected and
// logged by the caller while local delivery still happens.
func (p *Postgres) NotifyEvent(ctx context.Context, origin, tenant, typ string, data any) error {
	rawData, err := json.Marshal(data)
	if err != nil {
		return err
	}
	msg, err := json.Marshal(EventMessage{Origin: origin, Tenant: tenant, Type: typ, Data: rawData})
	if err != nil {
		return err
	}
	if len(msg) > 7900 {
		return fmt.Errorf("websocket event payload too large for NOTIFY: %d bytes", len(msg))
	}
	notifyCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err = p.pool.Exec(notifyCtx, `SELECT pg_notify('janus_events', $1)`, string(msg))
	return err
}

// ListenEvents holds a dedicated connection and dispatches cross-replica events until
// ctx is cancelled or the connection fails. Callers should reconnect on returned error.
func (p *Postgres) ListenEvents(ctx context.Context, handler func(EventMessage)) error {
	conn, err := pgx.Connect(ctx, p.databaseURL)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()
	if _, err := conn.Exec(ctx, "LISTEN janus_events"); err != nil {
		return err
	}
	for {
		notification, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		var msg EventMessage
		if err := json.Unmarshal([]byte(notification.Payload), &msg); err != nil || msg.Type == "" {
			continue
		}
		handler(msg)
	}
}
