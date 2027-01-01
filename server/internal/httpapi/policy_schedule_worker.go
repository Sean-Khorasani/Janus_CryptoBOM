package httpapi

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

// ApplyDuePolicySchedules promotes scheduled tenant policy activations whose
// effective time has passed, audits each activation and broadcasts updates.
func (a *API) ApplyDuePolicySchedules(ctx context.Context) (int, error) {
	applied, err := a.store.ApplyDueTenantPolicySchedules(ctx, time.Now().UTC())
	if err != nil {
		return 0, err
	}
	for _, st := range applied {
		if err := a.store.InsertAuditLog(ctx, &store.AuditLog{
			TenantID: st.TenantID, Username: "policy-scheduler", Action: "APPLY_POLICY_SCHEDULE",
			Details: fmt.Sprintf("version=%s scheduled_by=%s", st.ActiveVersion, st.UpdatedBy),
		}); err != nil {
			slog.Warn("scheduled policy audit write failed", "tenant", st.TenantID, "error", err)
		}
		if a.wsHub != nil {
			a.wsHub.BroadcastTenant(st.TenantID, "policy_switched", map[string]string{
				"active": st.ActiveVersion, "action": "scheduled",
			})
		}
	}
	return len(applied), nil
}

// RunPolicyScheduleWorker applies due policy schedules until ctx is cancelled.
func RunPolicyScheduleWorker(ctx context.Context, api *API, interval time.Duration) {
	if interval <= 0 {
		return
	}
	run := func() {
		runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if n, err := api.ApplyDuePolicySchedules(runCtx); err != nil {
			if ctx.Err() == nil {
				slog.Warn("policy schedule worker failed", "error", err)
			}
		} else if n > 0 {
			slog.Info("applied scheduled policy activations", "count", n)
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
