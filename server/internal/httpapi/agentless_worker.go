package httpapi

import (
	"context"
	"log/slog"
	"strings"
	"time"
	"unicode"

	"github.com/janus-cbom/janus/server/internal/store"
)

const agentlessJobsPerPass = 20

func (a *API) agentlessExecutor() agentlessRunner {
	if a.agentlessRunner != nil {
		return a.agentlessRunner
	}
	return sshAgentlessRunner{}
}

func sanitizeAgentlessError(message string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, message)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if len(cleaned) > 512 {
		cleaned = cleaned[:512]
	}
	return cleaned
}

// ProcessDueAgentlessSchedules enqueues jobs for due agentless schedules and
// advances their next run time.
func (a *API) ProcessDueAgentlessSchedules(ctx context.Context) (int, error) {
	return a.store.RunDueAgentlessSchedules(ctx, time.Now().UTC())
}

// ProcessAgentlessJobs claims and executes queued agentless scan jobs until
// the queue is empty or a per-pass bound is reached.
func (a *API) ProcessAgentlessJobs(ctx context.Context) (int, error) {
	processed := 0
	for processed < agentlessJobsPerPass {
		if err := ctx.Err(); err != nil {
			return processed, err
		}
		job, err := a.store.ClaimNextAgentlessJob(ctx)
		if err != nil {
			return processed, err
		}
		if job == nil {
			return processed, nil
		}
		a.executeAgentlessJob(ctx, job)
		processed++
	}
	return processed, nil
}

func (a *API) executeAgentlessJob(ctx context.Context, job *store.AgentlessScanJob) {
	finishFailed := func(message string) {
		if err := a.store.FinishAgentlessJob(ctx, job.JobID, "failed", "", sanitizeAgentlessError(message)); err != nil {
			slog.Warn("finish agentless job failed", "job_id", job.JobID, "error", err)
		}
	}
	target, err := a.store.GetAgentlessTargetForTenant(ctx, job.TenantID, job.TargetID)
	if err != nil {
		finishFailed("target lookup failed")
		return
	}
	if !target.Enabled {
		finishFailed("target is disabled")
		return
	}
	if target.CredentialID == "" {
		finishFailed("target has no credential assigned")
		return
	}
	cred, err := a.store.GetAgentlessCredentialForTenant(ctx, job.TenantID, target.CredentialID)
	if err != nil {
		finishFailed("credential lookup failed")
		return
	}
	secret, err := a.decryptTenantField(ctx, job.TenantID, cred.SecretCiphertext)
	if err != nil {
		finishFailed("credential decryption failed")
		return
	}
	passphrase := ""
	if cred.PassphraseCiphertext != "" {
		passphrase, err = a.decryptTenantField(ctx, job.TenantID, cred.PassphraseCiphertext)
		if err != nil {
			finishFailed("credential passphrase decryption failed")
			return
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, agentlessJobTimeout)
	defer cancel()
	output, runErr := a.agentlessExecutor().Run(runCtx, target, cred, secret, passphrase)
	if runErr != nil {
		finishFailed("scan failed: " + runErr.Error())
		return
	}
	if err := a.store.FinishAgentlessJob(ctx, job.JobID, "completed", output, ""); err != nil {
		slog.Warn("complete agentless job failed", "job_id", job.JobID, "error", err)
	}
}

// RunAgentlessWorker enqueues due agentless schedule runs and drains queued
// agentless scan jobs until ctx is cancelled.
func RunAgentlessWorker(ctx context.Context, api *API, interval time.Duration) {
	if interval <= 0 {
		return
	}
	run := func() {
		if n, err := api.ProcessDueAgentlessSchedules(ctx); err != nil {
			if ctx.Err() == nil {
				slog.Warn("agentless schedule worker failed", "error", err)
			}
		} else if n > 0 {
			slog.Info("enqueued agentless scan jobs", "count", n)
		}
		if n, err := api.ProcessAgentlessJobs(ctx); err != nil {
			if ctx.Err() == nil {
				slog.Warn("agentless job worker failed", "error", err)
			}
		} else if n > 0 {
			slog.Info("processed agentless scan jobs", "count", n)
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
