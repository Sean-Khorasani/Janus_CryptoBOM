package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// IssueWSTicket persists a short-lived single-use WebSocket ticket in the shared
// database. Putting tickets in PostgreSQL (rather than per-process memory) makes
// /api/ws work when the ticket is issued by one replica and redeemed on another
// behind a load balancer such as Arremon. Expired rows are swept opportunistically.
func (p *Postgres) IssueWSTicket(ctx context.Context, ticketID, username, role, tenant string, expires time.Time) error {
	if tenant == "" {
		tenant = "default"
	}
	_, err := p.pool.Exec(ctx, `
INSERT INTO ws_tickets (ticket_id, username, role, tenant, expires_at)
VALUES ($1, $2, $3, $4, $5)`, ticketID, username, role, tenant, expires)
	if err != nil {
		return err
	}
	_, _ = p.pool.Exec(ctx, `DELETE FROM ws_tickets WHERE expires_at <= $1`, time.Now())
	return nil
}

// ConsumeWSTicket validates and removes a ticket atomically. DELETE ... RETURNING
// ensures at most one concurrent request (on any replica) can redeem it, and the
// expiry check happens in the same statement.
func (p *Postgres) ConsumeWSTicket(ctx context.Context, ticketID string, now time.Time) (username, role, tenant string, ok bool, err error) {
	if ticketID == "" {
		return "", "", "", false, nil
	}
	err = p.pool.QueryRow(ctx, `
DELETE FROM ws_tickets
WHERE ticket_id = $1 AND expires_at > $2
RETURNING username, role, tenant`, ticketID, now).Scan(&username, &role, &tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	return username, role, tenant, true, nil
}
