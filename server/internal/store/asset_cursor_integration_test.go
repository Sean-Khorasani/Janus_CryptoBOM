package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestAssetsCursorTieBreakAnd50kLoadLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	// Tie-break ordering: same last_seen must order by host_uuid ASC and cross
	// the cursor boundary without duplicates or skips.
	tieSuffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tieTenant := "cursor-tie-" + tieSuffix
	tieHosts := []string{
		"tie-host-" + tieSuffix + "-b",
		"tie-host-" + tieSuffix + "-a",
		"tie-host-" + tieSuffix + "-c",
	}
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id=$1`, tieTenant)
	})
	sameSeen := time.Date(2027, 1, 1, 12, 0, 0, 123456000, time.UTC)
	for _, host := range tieHosts {
		if _, err := pg.pool.Exec(ctx, `INSERT INTO assets
(host_uuid, hostname, os_name, os_version, arch, execution_mode, last_seen, tenant_id, status, managed_agent)
VALUES ($1,$1,'linux','24.04','x86_64',1,$2,$3,'Idle',true)`, host, sameSeen, tieTenant); err != nil {
			t.Fatalf("insert tie asset: %v", err)
		}
	}
	var gotTie []string
	var cursorTime *time.Time
	cursorHost := ""
	for pageNum := 0; pageNum < 4; pageNum++ {
		page, total, err := pg.AssetsPaginated(ctx, FleetQueryParams{
			QueryParams:    QueryParams{Limit: 1, TenantID: tieTenant},
			CursorLastSeen: cursorTime, CursorHostUUID: cursorHost,
		})
		if err != nil {
			t.Fatalf("tie page %d: %v", pageNum, err)
		}
		if total != 3 {
			t.Fatalf("tie total = %d, want 3", total)
		}
		if len(page) == 0 {
			break
		}
		gotTie = append(gotTie, page[0].HostUUID)
		tm := page[0].LastSeen
		cursorTime = &tm
		cursorHost = page[0].HostUUID
	}
	wantTie := []string{tieHosts[1], tieHosts[0], tieHosts[2]}
	for i := range wantTie {
		if len(gotTie) != len(wantTie) || gotTie[i] != wantTie[i] {
			t.Fatalf("tie cursor order = %v, want %v", gotTie, wantTie)
		}
	}

	// 50k-asset seed and full cursor walk: stable keyset pagination must visit
	// every seeded asset exactly once, and a newly inserted newer asset must not
	// shift or duplicate items after the first page.
	loadSuffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "cursor-load-" + loadSuffix
	prefix := "load-" + loadSuffix + "-"
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE tenant_id=$1`, tenant)
	})
	seedStart := time.Now()
	tag, err := pg.pool.Exec(ctx, `INSERT INTO assets
(host_uuid, hostname, os_name, os_version, arch, execution_mode, last_seen, tenant_id, status, managed_agent)
SELECT $1 || lpad(g::text, 6, '0'), 'load-host-' || lpad(g::text, 6, '0'),
       'linux', '24.04', 'x86_64', 1,
       timestamptz '2027-01-01 00:00:00+00' - (g * interval '1 second'),
       $2, 'Idle', true
FROM generate_series(1, 50000) g`, prefix, tenant)
	if err != nil {
		t.Fatalf("seed 50k assets: %v", err)
	}
	if tag.RowsAffected() != 50000 {
		t.Fatalf("seeded %d assets, want 50000", tag.RowsAffected())
	}
	t.Logf("seeded 50000 assets in %s", time.Since(seedStart))

	const pageSize = 5000
	seen := make(map[string]struct{}, 50001)
	cursorTime = nil
	cursorHost = ""
	pages := 0
	var firstTotal int64
	queryStart := time.Now()
	var newHost string
	var newSeen time.Time
	for {
		page, total, err := pg.AssetsPaginated(ctx, FleetQueryParams{
			QueryParams:    QueryParams{Limit: pageSize, TenantID: tenant},
			CursorLastSeen: cursorTime, CursorHostUUID: cursorHost,
		})
		if err != nil {
			t.Fatalf("load page %d: %v", pages, err)
		}
		if pages == 0 {
			firstTotal = total
			if total != 50000 {
				t.Fatalf("initial total = %d, want 50000", total)
			}
			// Insert a newer asset after the first page; keyset pagination must
			// continue from the carried cursor without revisiting/shifting.
			newHost = prefix + "new"
			newSeen = time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
			if _, err := pg.pool.Exec(ctx, `INSERT INTO assets
(host_uuid, hostname, os_name, os_version, arch, execution_mode, last_seen, tenant_id, status, managed_agent)
VALUES ($1,$1,'linux','24.04','x86_64',1,$2,$3,'Idle',true)`, newHost, newSeen, tenant); err != nil {
				t.Fatalf("insert newer asset: %v", err)
			}
		}
		if len(page) == 0 {
			break
		}
		pages++
		for _, asset := range page {
			if asset.HostUUID == newHost {
				t.Fatalf("cursor walk returned newer asset %s that sorts before the first page", newHost)
			}
			if _, dup := seen[asset.HostUUID]; dup {
				t.Fatalf("cursor walk returned duplicate asset %s", asset.HostUUID)
			}
			seen[asset.HostUUID] = struct{}{}
		}
		last := page[len(page)-1]
		tm := last.LastSeen
		cursorTime = &tm
		cursorHost = last.HostUUID
		if len(page) < pageSize {
			break
		}
	}
	elapsed := time.Since(queryStart)
	if firstTotal != 50000 || len(seen) != 50000 || pages != 10 {
		t.Fatalf("cursor walk: total=%d seen=%d pages=%d, want 50000/50000/10", firstTotal, len(seen), pages)
	}
	if elapsed > 30*time.Second {
		t.Fatalf("50k cursor walk took %s, want <=30s", elapsed)
	}
	t.Logf("50k cursor walk: %d pages in %s (%.1f ms/page)", pages, elapsed, float64(elapsed.Milliseconds())/float64(pages))
}
