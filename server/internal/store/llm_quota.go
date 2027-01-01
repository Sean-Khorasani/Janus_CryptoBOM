package store

import (
	"context"
	"time"
)

// LLMTokenUsageSince sums input+output tokens recorded in llm_provenance since
// the given time for a tenant (createdBy empty) or for one job creator within
// the tenant. It is used to enforce daily tenant/per-user token quotas.
func (p *Postgres) LLMTokenUsageSince(ctx context.Context, tenantID, createdBy string, since time.Time) (int64, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var total int64
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(SUM(p.tokens_in + p.tokens_out), 0)::bigint
FROM llm_provenance p
JOIN llm_analysis_jobs j ON j.job_id = p.job_id
JOIN crypto_findings cf ON cf.finding_id = j.finding_id
JOIN assets a ON a.host_uuid = cf.host_uuid
WHERE a.tenant_id = $1 AND p.created_at >= $2
  AND ($3 = '' OR j.created_by = $3)`, tenantID, since, createdBy).Scan(&total)
	return total, err
}
