package httpapi

import (
	"context"
	"log/slog"
	"time"
)

// SyncDueCaseTicketLinks claims and syncs linked ITSM tickets whose last sync
// is older than interval. It returns the number of successful syncs.
func (a *API) SyncDueCaseTicketLinks(ctx context.Context, interval time.Duration) (int, error) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	links, err := a.store.ClaimDueCaseTicketLinks(ctx, time.Now().UTC().Add(-interval), 100)
	if err != nil {
		return 0, err
	}
	synced := 0
	for _, link := range links {
		out := a.syncCaseTicketCore(ctx, link.TenantID, link.CaseID, link.LinkID, "case-ticket-sync-worker")
		if out.InternalErr != nil {
			slog.Warn("case ticket background sync failed", "tenant", link.TenantID, "case_id", link.CaseID, "link_id", link.LinkID, "error", out.InternalErr)
			continue
		}
		if out.StatusCode >= 400 {
			slog.Warn("case ticket background sync error", "tenant", link.TenantID, "case_id", link.CaseID, "link_id", link.LinkID, "error", out.Error)
			continue
		}
		synced++
	}
	return synced, nil
}

// RunCaseTicketSyncWorker periodically syncs due case ticket links until ctx is cancelled.
func RunCaseTicketSyncWorker(ctx context.Context, api *API, interval time.Duration) {
	if interval <= 0 {
		return
	}
	run := func() {
		runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if n, err := api.SyncDueCaseTicketLinks(runCtx, interval); err != nil {
			if ctx.Err() == nil {
				slog.Warn("case ticket sync worker failed", "error", err)
			}
		} else if n > 0 {
			slog.Info("synced due case tickets", "count", n)
		}
	}
	run()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}
