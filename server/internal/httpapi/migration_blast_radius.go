package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/waveplan"
)

// migrationBlastRadius handles POST /api/migrations/blast-radius: a read-only
// bulk impact preview for a set of wave plans and/or host UUIDs before
// enqueueing migration commands or activating a wave.
func (a *API) migrationBlastRadius(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req waveplan.BlastRadiusRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	ctx := r.Context()
	tenant := TenantFromContext(ctx)

	plans, err := a.store.GetWavePlans(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	assets, err := a.store.Assets(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	metaList, err := a.store.ListAssetMetadataForTenant(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	metadata := make(map[string]*store.AssetMetadata, len(metaList))
	for i := range metaList {
		m := metaList[i]
		metadata[m.HostUUID] = &m
	}
	findings, err := a.store.Findings(ctx, 5000, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	migrations, err := a.store.Migrations(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	now := time.Now().UTC()
	windows, err := a.store.ListMitigationWindows(ctx, tenant, &now, &now)
	if err != nil {
		writeError(w, err)
		return
	}
	settings, err := a.store.GetTenantSettings(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	policy, err := a.store.GetMigrationApprovalPolicy(ctx, tenant)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		writeError(w, err)
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		policy = nil
	}

	preview, err := waveplan.ComputeBlastRadius(waveplan.BlastRadiusInput{
		Request:        req,
		Assets:         assets,
		Metadata:       metadata,
		Findings:       findings,
		Migrations:     migrations,
		Plans:          plans,
		Windows:        windows,
		Settings:       settings,
		ApprovalPolicy: policy,
		Now:            now,
	})
	if err != nil {
		switch {
		case errors.Is(err, waveplan.ErrBlastRadiusEmptyScope),
			errors.Is(err, waveplan.ErrBlastRadiusTooManyHosts),
			errors.Is(err, waveplan.ErrBlastRadiusTooManyWaves):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		case errors.Is(err, waveplan.ErrBlastRadiusUnknownPlan):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		default:
			writeError(w, err)
		}
		return
	}
	writeJSON(w, http.StatusOK, preview)
}
