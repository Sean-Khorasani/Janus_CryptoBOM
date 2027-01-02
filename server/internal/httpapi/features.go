package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/version"
)

// ---------------------------------------------------------------------------
// Compliance Report Generator (F4)
// ---------------------------------------------------------------------------
func (a *API) complianceReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	overview, err := a.store.Overview(r.Context(), TenantFromContext(r.Context()))
	if err != nil {
		writeError(w, err)
		return
	}
	assets, _ := a.store.Assets(r.Context(), TenantFromContext(r.Context()))
	findings, _ := a.store.Findings(r.Context(), 500, TenantFromContext(r.Context()))
	exceptions, _ := a.store.ListComplianceExceptionsTenant(r.Context(), TenantFromContext(r.Context()))
	profile := a.activeProfileForTenant(r.Context())

	// Apply active compliance exceptions to the live report: suppressed findings stay
	// in the inventory/triage workflow but do not count as compliance failures.
	now := time.Now()
	effective := make([]store.Finding, 0, len(findings))
	adjusted := *overview
	adjusted.CriticalFindings, adjusted.HighFindings = 0, 0
	for _, f := range findings {
		if store.ExceptionSuppresses(exceptions, f.PolicyRuleID, f.AssetRef, now) {
			continue
		}
		effective = append(effective, f)
		if f.Severity >= 4 {
			if f.Severity >= 5 {
				adjusted.CriticalFindings++
			} else {
				adjusted.HighFindings++
			}
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := complianceReportHTML(&adjusted, assets, effective, exceptions, profile)
	io.WriteString(w, html)
}

func complianceReportHTML(o *store.Overview, assets []store.Asset, findings []store.Finding, exceptions []store.ComplianceException, profile policy.Profile) string {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>Janus Compliance Report</title>")
	b.WriteString("<style>body{font-family:Segoe UI,Arial,sans-serif;margin:40px;color:#17211c;line-height:1.5}")
	b.WriteString("h1{border-bottom:2px solid #11845b;padding-bottom:8px}h2{margin-top:24px;color:#11845b}")
	b.WriteString("table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #dfe5dc;padding:8px;text-align:left}")
	b.WriteString("th{background:#edf1ea}.critical{color:#b42318;font-weight:700}.pass{color:#11845b}.warn{color:#b54708}")
	b.WriteString(".toolbar{display:flex;gap:8px;margin-bottom:16px}.toolbar button,.toolbar a{border:1px solid #dfe5dc;border-radius:5px;background:#fff;color:#17211c;padding:8px 12px;text-decoration:none;cursor:pointer}.footer{margin-top:32px;font-size:0.8em;color:#697469}</style></head><body>")

	b.WriteString("<nav class=\"toolbar\" aria-label=\"Report navigation\"><button type=\"button\" onclick=\"history.length > 1 ? history.back() : location.assign('/')\">Back</button><a href=\"/\">Home</a></nav>")
	fmt.Fprintf(&b, "<h1>Janus CryptoBOM Compliance Report</h1>")
	fmt.Fprintf(&b, "<p>Generated: %s | Active Policy: <strong>%s</strong> (RSA min %d, DH min %d, TLS 1.3: %v, Hybrid PQC: %v)</p>",
		time.Now().UTC().Format(time.RFC3339), profile.Version, profile.MinimumRSAKeyBits, profile.MinimumDHSafePrimeBits,
		profile.RequireTLS13, profile.RequireHybridPQTLS13)

	scoreClass := "pass"
	if o.ReadinessScore < 50 {
		scoreClass = "critical"
	} else if o.ReadinessScore < 80 {
		scoreClass = "warn"
	}
	fmt.Fprintf(&b, "<h2>Fleet Quantum-Readiness Score: <span class=\"%s\">%d/100</span></h2>", scoreClass, o.ReadinessScore)

	fmt.Fprintf(&b, "<h2>Executive Summary</h2>")
	fmt.Fprintf(&b, "<p>Assets: %d | Components: %d | Findings: %d | Critical: %d | High: %d | Stalled: %d | Open Migrations: %d</p>",
		o.Assets, o.Components, o.Findings, o.CriticalFindings, o.HighFindings, o.StalledAgents, o.OpenMigrations)

	b.WriteString("<h2>Regulatory Alignment</h2>")
	b.WriteString("<p class=\"warn\"><em>Note: compliance labels below reflect scanner findings against policy thresholds. They are evidence-dependent assessments, not formal certifications. A \"No findings\" result requires complete scan coverage to be meaningful.</em></p>")
	b.WriteString("<table><tr><th>Framework</th><th>Assessment</th><th>Remaining Gaps</th></tr>")
	b.WriteString("<tr><td>NIST FIPS 203/204/205</td>")
	if o.CriticalFindings == 0 && o.HighFindings < 5 {
		b.WriteString("<td class=\"pass\">NO CRITICAL FINDINGS</td><td>Verify full scan coverage</td>")
	} else {
		fmt.Fprintf(&b, "<td class=\"critical\">FINDINGS PRESENT</td><td>%d critical, %d high findings require remediation</td>", o.CriticalFindings, o.HighFindings)
	}
	b.WriteString("</tr><tr><td>CNSA 2.0</td>")
	if profile.PreferredKEM == "ML-KEM-1024" && profile.PreferredSignature == "ML-DSA-87" {
		b.WriteString("<td class=\"pass\">PROFILE ALIGNED</td><td>See NIST FIPS findings above</td>")
	} else {
		b.WriteString("<td class=\"warn\">PROFILE MISMATCH</td><td>Activate CNSA 2.0 profile for ML-KEM-1024 + ML-DSA-87</td>")
	}
	b.WriteString("</tr></table>")

	b.WriteString("<h2>Asset Inventory</h2><table><tr><th>Host</th><th>Platform</th><th>Mode</th><th>Last Seen</th><th>Status</th></tr>")
	for _, a := range assets {
		stallBadge := ""
		if time.Since(a.LastSeen) > 5*time.Minute {
			stallBadge = "<span class=\"critical\">STALLED</span>"
		}
		fmt.Fprintf(&b, "<tr><td>%s<br><small>%s</small></td><td>%s %s</td><td>%d</td><td>%s</td><td>%s</td></tr>",
			esc(a.Hostname), esc(a.HostUUID), a.OSName, a.OSVersion, a.ExecutionMode,
			a.LastSeen.Format(time.RFC3339), stallBadge)
	}
	b.WriteString("</table>")

	if len(exceptions) > 0 {
		b.WriteString("<h2>Compliance Exceptions</h2><table><tr><th>Rule</th><th>Asset</th><th>Reason</th><th>Status</th><th>Approved by</th><th>Expires</th></tr>")
		for _, e := range exceptions {
			expires := "never"
			if e.ExpiresAt != nil {
				expires = e.ExpiresAt.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
				esc(e.RuleID), esc(e.AssetRef), esc(e.Reason), esc(e.Status), esc(e.ApprovedBy), esc(expires))
		}
		b.WriteString("</table>")
	}

	b.WriteString("<h2>Critical & High Findings</h2><table><tr><th>Severity</th><th>Title</th><th>Asset</th><th>Algorithm</th><th>Rule</th></tr>")
	for _, f := range findings {
		if f.Severity >= 4 {
			fmt.Fprintf(&b, "<tr><td class=\"critical\">%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
				f.Severity, esc(f.Title), esc(f.AssetRef), esc(f.Algorithm), esc(f.PolicyRuleID))
		}
	}
	b.WriteString("</table>")

	b.WriteString("<div class=\"footer\">Janus CryptoBOM | Apache 2.0 | Generated from controller evidence | ")
	b.WriteString(time.Now().UTC().Format(time.RFC3339))
	b.WriteString("</div></body></html>")
	return b.String()
}

// ---------------------------------------------------------------------------
// PQC Lab Sandbox (F9)
// ---------------------------------------------------------------------------
func (a *API) pqcLabSimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Algorithm     string `json:"algorithm"`
		TargetService string `json:"target_service"`
		ConfigSnippet string `json:"config_snippet"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	profile := a.activeProfileForTenant(r.Context())
	replacement := profile.PreferredKEM
	algUpper := strings.ToUpper(req.Algorithm)
	if strings.Contains(algUpper, "RSA") || strings.Contains(algUpper, "ECDSA") || strings.Contains(algUpper, "DSA") {
		replacement = profile.PreferredSignature
	}

	simulated := map[string]interface{}{
		"simulation_id":         fmt.Sprintf("sim-%d", time.Now().UnixNano()),
		"input_algorithm":       req.Algorithm,
		"target_service":        req.TargetService,
		"recommended_kem":       profile.PreferredKEM,
		"recommended_signature": profile.PreferredSignature,
		"migration_patch": fmt.Sprintf("--- %s\n+++ %s\n@@ -1,3 +1,3 @@\n-use %s;\n+use %s;\n",
			req.TargetService, req.TargetService, req.Algorithm, replacement),
		"estimated_impact":     "LOW",
		"rollback_window_secs": 300,
		"validation_checklist": []string{"config-syntax", "daemon-reload", "tls13-handshake"},
		"dry_run_available":    true,
	}

	a.wsHub.Broadcast("lab_simulation", simulated)
	writeJSON(w, http.StatusOK, simulated)
}

// ---------------------------------------------------------------------------
// Crypto Health SLA Dashboard (F10)
// ---------------------------------------------------------------------------
func (a *API) slaMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	overview, err := a.store.Overview(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}

	migrations, err := a.store.Migrations(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	var succeeded, failed int
	for _, m := range migrations {
		switch m.State {
		case pb.MigrationStateSucceeded:
			succeeded++
		case pb.MigrationStateFailed:
			failed++
		}
	}
	total := succeeded + failed
	var successRatePct *float64
	if total > 0 {
		v := float64(succeeded) * 100.0 / float64(total)
		successRatePct = &v
	}

	findings, _ := a.store.Findings(ctx, 10000, tenant)
	var critTotal, critResolved, highTotal, highResolved int
	for _, f := range findings {
		switch f.Severity {
		case 5:
			critTotal++
			if f.Status == "resolved" {
				critResolved++
			}
		case 4:
			highTotal++
			if f.Status == "resolved" {
				highResolved++
			}
		}
	}
	var critPct, highPct *float64
	if critTotal > 0 {
		v := float64(critResolved) * 100.0 / float64(critTotal)
		critPct = &v
	}
	if highTotal > 0 {
		v := float64(highResolved) * 100.0 / float64(highTotal)
		highPct = &v
	}

	// SLA assignment breaches (UX-003): an assigned finding whose due_date has
	// passed while it is not in a closed state is "breached". Computed from
	// finding_assignments joined with current finding status.
	closedStatuses := map[string]bool{
		"remediated": true, "resolved": true, "accepted": true,
		"accepted_risk": true, "false-positive": true, "false_positive": true,
	}
	statusByID := make(map[string]string, len(findings))
	for _, f := range findings {
		statusByID[f.FindingID] = f.Status
	}
	assignments, _ := a.store.ListFindingAssignments(ctx)
	now := time.Now()
	var assignedTotal, breached int
	breachIDs := []string{}
	for _, asn := range assignments {
		// Tenant isolation: only assignments for findings visible in this tenant
		// (statusByID was built from the tenant-filtered findings list).
		if _, ok := statusByID[asn.FindingID]; !ok {
			continue
		}
		if asn.AssignedTo == "" && asn.DueDate == nil {
			continue
		}
		assignedTotal++
		if asn.DueDate != nil && asn.DueDate.Before(now) && !closedStatuses[statusByID[asn.FindingID]] {
			breached++
			breachIDs = append(breachIDs, asn.FindingID)
		}
	}

	certHealth, certErr := a.store.GetCertHealthForTenant(ctx, tenant)
	certHealthPayload := map[string]interface{}{
		"note": "Certificate expiry tracking requires TLS network scan results",
	}
	if certErr == nil && certHealth != nil {
		if certHealth.TotalTracked > 0 {
			certHealthPayload = map[string]interface{}{
				"expired":          certHealth.Expired,
				"expiring_30_days": certHealth.Expiring30,
				"expiring_90_days": certHealth.Expiring90,
				"total_tracked":    certHealth.TotalTracked,
			}
		} else {
			certHealthPayload["total_tracked"] = 0
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"readiness_score": overview.ReadinessScore,
		"cert_health":     certHealthPayload,
		"migration_sla": map[string]interface{}{
			"open_migrations":  overview.OpenMigrations,
			"total_completed":  succeeded,
			"total_failed":     failed,
			"success_rate_pct": successRatePct,
		},
		"finding_remediation": map[string]interface{}{
			"critical_total":          critTotal,
			"critical_resolved":       critResolved,
			"critical_remediated_pct": critPct,
			"high_total":              highTotal,
			"high_resolved":           highResolved,
			"high_remediated_pct":     highPct,
		},
		"sla_assignments": map[string]interface{}{
			"assigned_total":     assignedTotal,
			"breached":           breached,
			"on_track":           assignedTotal - breached,
			"breach_finding_ids": breachIDs,
		},
	})
}

// ---------------------------------------------------------------------------
// Agent Auto-Upgrade Info (F12)
// ---------------------------------------------------------------------------
// signedUpdateManifest builds an authenticated version advisory (WP-018): a canonical JSON
// string of the authoritative server/agent versions + a fresh timestamp, plus an HMAC over it
// keyed by the command-signing key. An agent verifies it with command_sig::verify_blob_hmac,
// so a MITM cannot spoof or downgrade the recommended version even independent of transport
// security. Returns (manifest JSON, hex signature).
func signedUpdateManifest(key []byte, nowUnix int64) (string, string) {
	return signedUpdateManifestWithArtifacts(key, nowUnix, version.Version, nil)
}

func (a *API) agentUpgradeInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// F12 version-compatibility advisory. Self-updating binary distribution is out of scope
	// (it needs safe in-place swap); the advisory itself is now a SIGNED update manifest
	// (WP-018) — the agent authenticates the server/recommended version with the command key
	// (verify_blob_hmac), so the advisory cannot be spoofed or downgraded by a MITM.
	recommendedVersion := version.Version
	if a.cfg.AgentUpdateVersion != "" {
		recommendedVersion = a.cfg.AgentUpdateVersion
	}
	policy := a.agentUpdatePolicyForRequest(r)
	hostUUID := strings.TrimSpace(r.URL.Query().Get("host_uuid"))
	requestedChannel := strings.TrimSpace(r.URL.Query().Get("channel"))
	nowUTC := time.Now().UTC()
	eligible := true
	groupLookupOK := true
	var hostGroupIDs []string
	needsGroups := len(policy.TargetGroupIDs) > 0 || len(policy.RolloutRings) > 0
	if hostUUID != "" && needsGroups {
		ids, gerr := a.store.AgentGroupIDsForHost(r.Context(), policy.TenantID, hostUUID)
		if gerr != nil {
			groupLookupOK = false
		} else {
			hostGroupIDs = ids
		}
	}
	if hostUUID != "" {
		if needsGroups {
			eligible = groupLookupOK && agentUpdateRolloutEligibleWithGroups(policy, hostUUID, requestedChannel, recommendedVersion, nowUTC, hostGroupIDs)
		} else {
			eligible = agentUpdateRolloutEligible(policy, hostUUID, requestedChannel, recommendedVersion)
		}
	}
	selectedRing := ""
	selectedRingIndex := -1
	if hostUUID != "" && groupLookupOK && len(policy.RolloutRings) > 0 {
		if idx := agentUpdateMatchingRingIndex(policy, hostGroupIDs); idx >= 0 {
			selectedRing = policy.RolloutRings[idx].Name
			selectedRingIndex = idx
		}
	}
	var promotionGate *updatePromotionGateStatus
	promotionBlocked := false
	if hostUUID != "" && policyPromotionGateEnabled(policy) {
		gate, gerr := a.evaluateUpdateRingPromotion(r.Context(), policy, recommendedVersion, nowUTC)
		if gerr != nil {
			eligible = false
			promotionBlocked = true
		} else {
			promotionGate = gate
			promotionGate.BlockedRing = promotionBlockingRing(gate, selectedRingIndex)
			if !ringPromotionAllows(gate, selectedRingIndex) {
				eligible = false
				promotionBlocked = true
			}
		}
	}
	var artifacts []agentUpdateArtifact
	if eligible {
		artifacts = scanAgentUpdateArtifacts(a.cfg.AgentUpdateDir)
	}
	manifest, manifestSig := signedUpdateManifestWithArtifacts(a.cfg.CommandSigningKey, time.Now().Unix(), recommendedVersion, artifacts)
	autoUpgrade := eligible && len(artifacts) > 0
	note := "Self-updating binary distribution is not enabled; deploy agents via your package manager, container image, or portable bundle."
	if autoUpgrade {
		note = "Signed agent update artifacts are available for the listed platforms; agents must verify the manifest signature and artifact SHA-256 before swapping binaries."
	} else if !eligible {
		if promotionBlocked {
			if promotionGate != nil && promotionGate.BlockedRing != "" {
				note = fmt.Sprintf("Agent update withheld by the tenant rollout policy: automatic ring promotion gate is blocked by ring %q (coverage or command-failure criteria not met).", promotionGate.BlockedRing)
			} else {
				note = "Agent update withheld by the tenant rollout policy: automatic ring promotion gate evaluation failed."
			}
		} else {
			note = "Agent update withheld by the tenant rollout policy (channel mismatch, paused rollout, target group/rollout ring mismatch, outside the rollout percentage, or outside the maintenance window)."
		}
	}
	rolloutPolicy := map[string]interface{}{
		"channel":           policy.Channel,
		"rollout_percent":   policy.RolloutPercent,
		"paused":            policy.Paused,
		"maintenance_start": policy.MaintenanceStart,
		"maintenance_end":   policy.MaintenanceEnd,
		"maintenance_open":  agentMaintenanceWindowOpen(policy, nowUTC),
		"target_group_ids":  policy.TargetGroupIDs,
		"rollout_rings":     policy.RolloutRings,
		"selected_ring":     selectedRing,
		"ring_index":        selectedRingIndex,
		"eligible":          eligible,
	}
	if promotionGate != nil {
		rolloutPolicy["promotion_gate"] = promotionGate
	}
	resp := map[string]interface{}{
		"server_version":         version.Version,
		"agent_protocol_version": version.AgentProtocolVersion,
		"recommended_version":    recommendedVersion,
		"auto_upgrade_available": autoUpgrade,
		"artifacts":              artifacts,
		"note":                   note,
		"signed_manifest":        manifest,
		"manifest_signature":     manifestSig,
		"rollout_policy":         rolloutPolicy,
	}
	agentProto := strings.TrimSpace(r.URL.Query().Get("agent_protocol"))
	agentVer := strings.TrimSpace(r.URL.Query().Get("agent_version"))
	if agentProto != "" || agentVer != "" {
		outdated := false
		reason := ""
		// Protocol is a monotonically increasing integer; lower means the agent is behind.
		if agentProto != "" && agentProto != version.AgentProtocolVersion {
			ai, e1 := strconv.Atoi(agentProto)
			si, e2 := strconv.Atoi(version.AgentProtocolVersion)
			switch {
			case e1 == nil && e2 == nil && ai < si:
				outdated = true
				reason = fmt.Sprintf("agent protocol v%s is older than the server's v%s; upgrade the agent", agentProto, version.AgentProtocolVersion)
			case e1 == nil && e2 == nil && ai > si:
				reason = fmt.Sprintf("agent protocol v%s is newer than the server's v%s; upgrade the server", agentProto, version.AgentProtocolVersion)
			}
		}
		if reason == "" && agentVer != "" && agentVer != version.Version {
			reason = fmt.Sprintf("agent version %s differs from server %s", agentVer, version.Version)
		}
		resp["agent_outdated"] = outdated
		resp["upgrade_recommended"] = outdated
		if reason != "" {
			resp["reason"] = reason
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---------------------------------------------------------------------------
// Audit Log Export (F27)
// ---------------------------------------------------------------------------
func (a *API) exportAuditLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	logs, err := a.store.ListAuditLogsByTenant(r.Context(), TenantFromContext(r.Context()), 100)
	if err != nil {
		writeError(w, err)
		return
	}
	format := r.URL.Query().Get("format")
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", "attachment; filename=\"janus-audit-log.csv\"")
		fmt.Fprintln(w, "timestamp,username,action,details")
		for _, l := range logs {
			fmt.Fprintf(w, "%s,%s,%s,%s\n",
				l.CreatedAt.Format(time.RFC3339), csvEsc(l.Username), csvEsc(l.Action), csvEsc(l.Details))
		}
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

// ---------------------------------------------------------------------------
// Rate Limiting Middleware (F26)
// ---------------------------------------------------------------------------
// HostRateLimit applies a per-host_uuid sliding-minute limit to authenticated
// agent endpoints so one misbehaving/looping agent cannot exhaust the shared DB
// budget (JT-025). Over-limit requests receive explicit 429 + Retry-After
// (backpressure) rather than silent loss; other hosts are unaffected.
func HostRateLimit(maxPerMinute int, next http.Handler) http.Handler {
	if maxPerMinute <= 0 {
		return next
	}
	type hostWindow struct {
		count   int
		resetAt time.Time
	}
	var mu sync.Mutex
	hosts := make(map[string]*hostWindow)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.URL.Query().Get("host_uuid"))
		if key == "" {
			key = "ip:" + resolvedClientIP(r)
		}
		mu.Lock()
		now := time.Now()
		if len(hosts) > 8192 {
			for k, v := range hosts {
				if now.After(v.resetAt) {
					delete(hosts, k)
				}
			}
		}
		hw, ok := hosts[key]
		if !ok || now.After(hw.resetAt) {
			hw = &hostWindow{resetAt: now.Add(time.Minute)}
			hosts[key] = hw
		}
		hw.count++
		current := hw.count
		mu.Unlock()
		if current > maxPerMinute {
			w.Header().Set("Retry-After", "30")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "agent rate limit exceeded", "retry_after": "30"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func RateLimit(maxPerMinute int, next http.Handler) http.Handler {
	type clientWindow struct {
		count   int
		resetAt time.Time
	}
	var mu sync.Mutex
	clients := make(map[string]*clientWindow)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Key by effective client IP, not ip:port - the ephemeral source port
		// varies per connection and would otherwise bypass the limit. Behind
		// trusted proxies this resolves the real client from X-Forwarded-For.
		key := resolvedClientIP(r)
		mu.Lock()
		now := time.Now()
		// Bound memory: sweep expired windows when the table grows (the original
		// implementation never evicted, leaking one entry per distinct client).
		if len(clients) > 4096 {
			for k, v := range clients {
				if now.After(v.resetAt) {
					delete(clients, k)
				}
			}
		}
		cw, ok := clients[key]
		if !ok || now.After(cw.resetAt) {
			cw = &clientWindow{resetAt: now.Add(1 * time.Minute)}
			clients[key] = cw
		}
		cw.count++
		current := cw.count
		mu.Unlock()

		if current > maxPerMinute {
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded", "retry_after": "60"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
