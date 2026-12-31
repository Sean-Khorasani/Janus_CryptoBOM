package store

import (
	"context"
	"fmt"
)

// schemaMigrationLockKey is a process-independent PostgreSQL advisory lock key
// held for the duration of EnsureSchema. Multiple Janus replicas behind a load
// balancer (e.g. an Arremon pool) may start simultaneously against an empty
// database; serializing migrations prevents concurrent DDL races.
const schemaMigrationLockKey int64 = 0x4a616e757343424d // "JanusCBM"

func (p *Postgres) EnsureSchema(ctx context.Context) error {
	// Hold a session-level advisory lock on one dedicated connection so all
	// replicas run pending migrations one at a time. If the connection drops,
	// PostgreSQL releases the lock automatically.
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("acquire schema migration lock: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey)
	}()

	// Ensure the schema_version table exists for old databases being migrated
	_, _ = conn.Exec(ctx, `
CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  description TEXT NOT NULL DEFAULT ''
)`)

	// Read current schema version
	currentVersion := 0
	err = conn.QueryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&currentVersion)
	if err != nil {
		currentVersion = 0
	}

	// Run pending migrations
	for _, m := range migrations {
		if m.Version <= currentVersion {
			continue
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration v%d: %w", m.Version, err)
		}
		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("apply migration v%d (%s): %w", m.Version, m.Description, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_version (version, description) VALUES ($1, $2)`, m.Version, m.Description); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("record migration v%d: %w", m.Version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration v%d: %w", m.Version, err)
		}
	}

	return nil
}
