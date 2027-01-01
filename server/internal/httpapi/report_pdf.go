package httpapi

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/janus-cbom/janus/server/internal/reportpdf"
	"github.com/janus-cbom/janus/server/internal/store"
)

// buildPosturePDF renders an executive tenant posture summary PDF from the
// tenant overview metrics (no finding payloads or secrets).
func (a *API) buildPosturePDF(ctx context.Context, tenantID, scheduleID string) ([]byte, string, error) {
	overview, err := a.store.Overview(ctx, tenantID)
	if err != nil {
		return nil, "", fmt.Errorf("build posture PDF overview: %w", err)
	}
	return buildOverviewPDF(tenantID, scheduleID, overview), "application/pdf", nil
}

func buildOverviewPDF(tenantID, scheduleID string, overview *store.Overview) []byte {
	if overview == nil {
		overview = &store.Overview{}
	}
	if tenantID == "" {
		tenantID = "default"
	}
	lines := []string{
		fmt.Sprintf("Generated at: %s", time.Now().UTC().Format(time.RFC3339)),
		fmt.Sprintf("Tenant: %s", tenantID),
	}
	if scheduleID != "" {
		lines = append(lines, fmt.Sprintf("Schedule / job: %s", scheduleID))
	}
	lines = append(lines,
		"",
		"Posture summary",
		"---------------",
		fmt.Sprintf("Readiness score: %d / 100", overview.ReadinessScore),
		fmt.Sprintf("Assets: %d", overview.Assets),
		fmt.Sprintf("Cryptographic components: %d", overview.Components),
		fmt.Sprintf("Findings (total): %d", overview.Findings),
		fmt.Sprintf("  Critical: %d", overview.CriticalFindings),
		fmt.Sprintf("  High: %d", overview.HighFindings),
		fmt.Sprintf("  Medium: %d", overview.MediumFindings),
		fmt.Sprintf("  Low: %d", overview.LowFindings),
		fmt.Sprintf("Open migrations: %d", overview.OpenMigrations),
		fmt.Sprintf("Stalled agents: %d", overview.StalledAgents),
	)
	if len(overview.ReadinessBreakdown) > 0 {
		lines = append(lines, "", "Readiness breakdown", "-------------------")
		keys := make([]string, 0, len(overview.ReadinessBreakdown))
		for k := range overview.ReadinessBreakdown {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			lines = append(lines, fmt.Sprintf("  %s: %d", k, overview.ReadinessBreakdown[k]))
		}
	}
	if len(overview.AlgorithmHistogram) > 0 {
		lines = append(lines, "", "Algorithm inventory", "-------------------")
		keys := make([]string, 0, len(overview.AlgorithmHistogram))
		for k := range overview.AlgorithmHistogram {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			lines = append(lines, fmt.Sprintf("  %s: %d", k, overview.AlgorithmHistogram[k]))
		}
	}
	return reportpdf.RenderTextPDF("Janus CryptoBOM Posture Summary", lines)
}
