package httpapi

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"strconv"
	"time"
)

const (
	// trendsReportWindowDays is the lookback window for scheduled/exported
	// posture trend CSV reports (JT-044).
	trendsReportWindowDays = 90
	// trendsReportMaxPoints matches the store's ListPostureSnapshots limit cap.
	trendsReportMaxPoints = 1000
)

// buildTrendsCSV renders caller-tenant posture snapshots from the last 90 days
// (up to 1000 points, chronological ascending as returned by the store) as an
// RFC 4180 CSV table suitable for spreadsheet charts and auditor review. A
// tenant with no snapshots yet receives a valid header-only CSV rather than an
// error so scheduled deliveries still complete cleanly.
func (a *API) buildTrendsCSV(ctx context.Context, tenantID string) ([]byte, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	since := time.Now().UTC().AddDate(0, 0, -trendsReportWindowDays)
	points, err := a.store.ListPostureSnapshots(ctx, tenantID, since, trendsReportMaxPoints)
	if err != nil {
		return nil, fmt.Errorf("list posture snapshots for trend report: %w", err)
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{
		"captured_at", "readiness_score", "assets", "components", "findings",
		"critical_findings", "high_findings", "medium_findings", "low_findings",
		"open_migrations", "stalled_agents",
	}); err != nil {
		return nil, err
	}
	for _, p := range points {
		row := []string{
			p.CapturedAt.UTC().Format(time.RFC3339),
			strconv.Itoa(p.ReadinessScore),
			strconv.FormatInt(p.Assets, 10),
			strconv.FormatInt(p.Components, 10),
			strconv.FormatInt(p.Findings, 10),
			strconv.FormatInt(p.CriticalFindings, 10),
			strconv.FormatInt(p.HighFindings, 10),
			strconv.FormatInt(p.MediumFindings, 10),
			strconv.FormatInt(p.LowFindings, 10),
			strconv.FormatInt(p.OpenMigrations, 10),
			strconv.FormatInt(p.StalledAgents, 10),
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
