package grpcserver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/notify"
	"github.com/janus-cbom/janus/server/internal/orchestrator"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/telemetry"
	"github.com/janus-cbom/janus/server/internal/version"
	"github.com/janus-cbom/janus/server/internal/ws"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// webhookCircuit tracks failure state for circuit-breaking.
type webhookCircuit struct {
	mu            sync.Mutex
	failures      map[string]int       // url -> consecutive failure count
	cooldownUntil map[string]time.Time // url -> cooldown expiry
}

func (wc *webhookCircuit) recordFailure(url string) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	wc.failures[url]++
	if wc.failures[url] >= 5 {
		wc.cooldownUntil[url] = time.Now().Add(60 * time.Second)
	}
}

func (wc *webhookCircuit) recordSuccess(url string) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	delete(wc.failures, url)
	delete(wc.cooldownUntil, url)
}

func (wc *webhookCircuit) isOpen(url string) bool {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	if cooldown, ok := wc.cooldownUntil[url]; ok && time.Now().Before(cooldown) {
		return true
	}
	return false
}

type Server struct {
	pb.UnimplementedJanusTelemetryServer
	store   store.Store
	policy  *policy.Engine
	orch    *orchestrator.Orchestrator
	circuit *webhookCircuit
	wsHub   *ws.Hub
	// notifier delivers human-facing critical-finding alerts to operator channels
	// (Slack/email/PagerDuty, OPS-003). Nil/disabled when no channel is configured.
	notifier *notify.Dispatcher
	tracer   *telemetry.Tracer
	// webhookWg tracks in-flight fire-and-forget webhook dispatches so a
	// graceful shutdown can wait for them to finish instead of dropping
	// critical-finding notifications mid-flight (OPS-001).
	webhookWg sync.WaitGroup
}

// SetNotifier wires the operator notification dispatcher (OPS-003). Optional; when unset or
// disabled, critical-finding alerting is a no-op (SIEM webhooks still fire independently).
func (s *Server) SetNotifier(n *notify.Dispatcher) { s.notifier = n }

func New(store store.Store, policy *policy.Engine, orch *orchestrator.Orchestrator, wsHub *ws.Hub) *Server {
	return &Server{
		store:  store,
		policy: policy,
		orch:   orch,
		wsHub:  wsHub,
		circuit: &webhookCircuit{
			failures:      make(map[string]int),
			cooldownUntil: make(map[string]time.Time),
		},
	}
}

// WaitWebhooks blocks until all in-flight webhook dispatches complete or the
// timeout elapses, whichever comes first. It returns true if all dispatches
// drained cleanly and false if the timeout was hit (OPS-001). Call this after
// the gRPC server's GracefulStop so no new dispatches are started while waiting.
func (s *Server) WaitWebhooks(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		s.webhookWg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// agentAllowedForHost binds a per-agent gRPC identity to its asset host_uuid and
// re-checks credential status on every message so revocation terminates an open stream.
// In legacy shared mode there is no janus-agent-id metadata and calls fall through.
func (s *Server) agentAllowedForHost(ctx context.Context, hostUUID string) bool {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return true
	}
	ids := md.Get("janus-agent-id")
	if len(ids) == 0 || ids[0] == "" {
		return true
	}
	cred, err := s.store.GetAgentCredential(ctx, ids[0])
	if err != nil || cred == nil || cred.Status != "active" {
		return false
	}
	if cred.HostUUID == "" || cred.HostUUID != hostUUID {
		return false
	}
	return true
}

func (s *Server) RegisterAgent(ctx context.Context, reg *pb.AgentRegistration) (*pb.AgentRegistrationAck, error) {
	if reg.HostUuid == "" || reg.Hostname == "" {
		return nil, fmt.Errorf("host_uuid and hostname are required")
	}
	if reg.HostUuid == "ci-cd-runner" {
		return nil, fmt.Errorf("ci-cd-runner is a reserved scan identity and cannot register as a managed agent")
	}
	if !s.agentAllowedForHost(ctx, reg.HostUuid) {
		return nil, status.Error(codes.PermissionDenied, "agent credential is not authorized for host_uuid")
	}
	observedIP := ""
	if remote, ok := peer.FromContext(ctx); ok {
		observedIP = remote.Addr.String()
		if host, _, err := net.SplitHostPort(observedIP); err == nil {
			observedIP = host
		}
	}
	tenant := s.resolveAgentTenant(ctx)
	if err := s.store.UpsertAgent(ctx, reg, observedIP, tenant); err != nil {
		return nil, err
	}
	s.wsHub.BroadcastTenant(tenant, "agent_registered", map[string]any{"host_uuid": reg.HostUuid, "hostname": reg.Hostname, "observed_ip": observedIP, "agent_version": reg.AgentVersion})
	return &pb.AgentRegistrationAck{
		HostUuid:      reg.HostUuid,
		Accepted:      true,
		ControllerId:  "janus-controller",
		PolicyVersion: s.activePolicyVersionForTenant(ctx, tenant),
		EnabledCapabilities: []string{
			"cbom-intake",
			"pqc-policy-assessment",
			"signed-active-migration",
		},
		Message: "registered",
	}, nil
}

// resolveAgentTenant maps an incoming registration to its tenant. When the agent
// presents a janus-agent-id (per-agent auth, WP-029 P1) we read the tenant that was
// assigned at enrollment (`agent enroll --tenant`); otherwise the asset lands in the
// "default" tenant. The asset's tenant is then set once on first registration.
func (s *Server) resolveAgentTenant(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "default"
	}
	ids := md.Get("janus-agent-id")
	if len(ids) == 0 || ids[0] == "" {
		return "default"
	}
	cred, err := s.store.GetAgentCredential(ctx, ids[0])
	if err != nil || cred == nil || cred.TenantID == "" {
		return "default"
	}
	return cred.TenantID
}

// hostTenant resolves the tenant that owns a host so real-time events only reach that
// tenant's WebSocket clients (WP-020). On any error it returns "" — BroadcastTenant then
// falls back to a fleet-wide send, matching the pre-tenant behavior rather than dropping
// the event.
func (s *Server) hostTenant(ctx context.Context, hostUUID string) string {
	t, err := s.store.AssetTenant(ctx, hostUUID)
	if err != nil {
		return ""
	}
	return t
}

func (s *Server) StreamTelemetry(stream pb.JanusTelemetry_StreamTelemetryServer) error {
	var hostUUID string
	for {
		payload, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if payload.HostUuid == "" {
			return fmt.Errorf("payload host_uuid is required")
		}
		if !s.agentAllowedForHost(stream.Context(), payload.HostUuid) {
			return status.Error(codes.PermissionDenied, "agent credential is not authorized for host_uuid")
		}
		hostUUID = payload.HostUuid
		hostTenantID := s.hostTenant(stream.Context(), payload.HostUuid)
		if hostTenantID == "" {
			hostTenantID = s.resolveAgentTenant(stream.Context())
		}
		s.assessForTenant(stream.Context(), payload, hostTenantID)
		if err := s.store.InsertTelemetry(stream.Context(), payload); err != nil {
			return err
		}

		// Telemetry Webhook Dispatch Feature
		hasCritical := false
		for _, f := range payload.Findings {
			if f.Severity >= 5 { // Critical
				hasCritical = true
				break
			}
		}
		if hasCritical {
			s.webhookWg.Add(1)
			go func() {
				defer s.webhookWg.Done()
				s.dispatchWebhooks(payload, hostTenantID)
			}()
			s.webhookWg.Add(1)
			go func() {
				defer s.webhookWg.Done()
				s.dispatchNotifications(payload, hostTenantID)
			}()
		}

		slog.Info("telemetry received",
			"host_uuid", payload.HostUuid,
			"telemetry_id", payload.TelemetryId,
			"components", len(payload.Components),
			"findings", len(payload.Findings),
			"network_obs", len(payload.NetworkObservations),
		)
		// Broadcast telemetry update to WebSocket clients in the host's tenant (WP-020).
		s.wsHub.BroadcastTenant(hostTenantID, "telemetry_update", map[string]interface{}{
			"host_uuid":   payload.HostUuid,
			"components":  len(payload.Components),
			"findings":    len(payload.Findings),
			"network_obs": len(payload.NetworkObservations),
			"critical":    hasCriticalFindings(payload),
		})

		migrationCommands, err := s.store.DrainMigrationCommands(stream.Context(), hostUUID)
		if err != nil {
			return err
		}
		for _, cmd := range migrationCommands {
			if err := stream.Send(cmd); err != nil {
				_ = s.store.RequeueMigrationCommands(stream.Context(), hostUUID)
				return err
			}
			if err := s.store.MarkMigrationCommandDelivered(stream.Context(), cmd.CommandId); err != nil {
				return err
			}
		}
		agentCommands, err := s.store.DrainAgentCommands(stream.Context(), hostUUID)
		if err != nil {
			return err
		}
		for _, cmd := range agentCommands {
			if err := stream.Send(cmd); err != nil {
				return err
			}
			if err := s.store.MarkAgentCommandDelivered(stream.Context(), cmd.CommandId); err != nil {
				return err
			}
		}
	}
}

func (s *Server) ReportMigrationStatus(stream pb.JanusTelemetry_ReportMigrationStatusServer) error {
	var lastCommandID string
	for {
		report, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&pb.MigrationStatusAck{
				CommandId: lastCommandID,
				Accepted:  true,
				Message:   "status reports accepted",
			})
		}
		if err != nil {
			return err
		}
		lastCommandID = report.CommandId
		if !s.agentAllowedForHost(stream.Context(), report.HostUuid) {
			return status.Error(codes.PermissionDenied, "agent credential is not authorized for host_uuid")
		}
		if err := s.store.UpdateMigrationStatus(stream.Context(), report); err != nil {
			return err
		}
		slog.Info("migration status",
			"command_id", report.CommandId,
			"host_uuid", report.HostUuid,
			"state", report.State,
			"success", report.Success,
		)
		s.wsHub.BroadcastTenant(s.hostTenant(stream.Context(), report.HostUuid), "migration_status", map[string]interface{}{
			"command_id": report.CommandId,
			"host_uuid":  report.HostUuid,
			"state":      report.State,
			"success":    report.Success,
		})
	}
}

// severityLabel maps a numeric severity to a human-readable label.
func severityLabel(sev int32) string {
	switch {
	case sev >= 5:
		return "critical"
	case sev == 4:
		return "high"
	case sev == 3:
		return "medium"
	case sev == 2:
		return "low"
	default:
		return "info"
	}
}

// buildSIEMEvent constructs a structured SIEM event map for a single critical finding.
func buildSIEMEvent(payload *pb.CbomTelemetryPayload, f *pb.CryptoFinding, prof policy.Profile) map[string]interface{} {
	remHint := ""
	if rule, ok := policy.GetRule(f.PolicyRuleId); ok {
		remHint = rule.RemediationHint
	}

	evidenceCtx := ""
	if len(f.EvidenceIds) > 0 {
		evidenceCtx = f.EvidenceIds[0]
	}

	return map[string]interface{}{
		"event_type":    "janus.finding.critical",
		"event_version": "1.0",
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
		"source": map[string]interface{}{
			"product":   "Janus CryptoBOM",
			"version":   version.Version,
			"host_uuid": payload.HostUuid,
		},
		"finding": map[string]interface{}{
			"finding_id":       f.FindingId,
			"rule_id":          f.PolicyRuleId,
			"title":            f.Title,
			"severity":         f.Severity,
			"severity_label":   severityLabel(f.Severity),
			"algorithm":        f.Algorithm,
			"asset_ref":        f.AssetRef,
			"confidence":       0,
			"status":           "open",
			"first_seen_at":    time.Now().UTC().Format(time.RFC3339),
			"evidence_context": evidenceCtx,
		},
		"remediation": map[string]interface{}{
			"rule_hint":            remHint,
			"migration_target_kem": prof.PreferredKEM,
			"migration_target_sig": prof.PreferredSignature,
		},
	}
}

// redactURL strips path, query, fragment and userinfo from a URL so logs never
// expose webhook tokens embedded in URL paths/queries.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[redacted-url]"
	}
	return u.Scheme + "://" + u.Host + "/[redacted]"
}

// signWebhookBody returns the GitHub-style HMAC-SHA256 signature of a webhook body
// keyed by the per-webhook secret, so receivers can verify authenticity and integrity
// (HTTP-02). Empty secret yields an empty signature (no header is sent).
func signWebhookBody(secret string, body []byte) string {
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) dispatchWebhooks(payload *pb.CbomTelemetryPayload, tenant string) {
	webhooks, err := s.store.GetWebhooks(context.Background(), tenant)
	if err != nil {
		slog.Error("failed to load webhooks for alerts", "error", err)
		return
	}
	if len(webhooks) == 0 {
		return
	}

	// Collect critical findings and build one SIEM event per finding.
	prof := s.activeProfileForTenant(context.Background(), tenant)
	var events [][]byte
	for _, f := range payload.Findings {
		if f.Severity < 5 {
			continue
		}
		evt := buildSIEMEvent(payload, f, prof)
		body, err := json.Marshal(evt)
		if err != nil {
			slog.Warn("failed to marshal SIEM event", "finding_id", f.FindingId, "error", err)
			continue
		}
		events = append(events, body)
	}
	if len(events) == 0 {
		return
	}

	client := netguard.NewSafeClient(10 * time.Second)

	for _, wh := range webhooks {
		if !wh.Active {
			continue
		}
		// Circuit breaker check
		if s.circuit.isOpen(wh.URL) {
			slog.Warn("webhook circuit open, skipping dispatch", "url", redactURL(wh.URL), "host_uuid", payload.HostUuid, "telemetry_id", payload.TelemetryId)
			metrics.ObserveWebhook("skipped")
			continue
		}

		// Dispatch one request per critical finding event.
		for _, body := range events {
			// Retry up to 3 times with exponential backoff
			start := time.Now()
			var lastErr error
			success := false
			for attempt := 0; attempt < 3; attempt++ {
				if attempt > 0 {
					backoff := time.Duration(1<<uint(attempt-1)) * time.Second
					time.Sleep(backoff)
				}

				req, reqErr := http.NewRequestWithContext(context.Background(), "POST", wh.URL, bytes.NewReader(body))
				if reqErr != nil {
					lastErr = reqErr
					continue
				}
				req.Header.Set("Content-Type", "application/json")
				if wh.SecretToken != "" {
					req.Header.Set("X-Janus-Token", wh.SecretToken)
					// Sign the body so receivers can verify it wasn't forged/altered
					// (HTTP-02). Static token kept for backward compatibility.
					req.Header.Set("X-Janus-Signature", signWebhookBody(wh.SecretToken, body))
				}

				resp, respErr := client.Do(req)
				if respErr != nil {
					lastErr = respErr
					continue
				}
				// Drain body for connection reuse
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()

				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					success = true
					break
				}
				lastErr = fmt.Errorf("webhook returned status %d", resp.StatusCode)
			}

			if success {
				s.circuit.recordSuccess(wh.URL)
				metrics.ObserveWebhook("success")
			} else {
				slog.Error("failed to send webhook after 3 attempts", "url", redactURL(wh.URL), "error", lastErr, "host_uuid", payload.HostUuid, "telemetry_id", payload.TelemetryId)
				s.circuit.recordFailure(wh.URL)
				metrics.ObserveWebhook("failed")
			}
			metrics.ObserveWebhookLatency(time.Since(start).Seconds())
		}
	}
}

// dispatchNotifications sends a human-facing alert per critical finding to the
// deployment-global env-configured channels (Slack/email/PagerDuty, OPS-003) and
// to persisted tenant-scoped notification routes with dedup/quiet/retry.
// Independent of the per-tenant SIEM webhook path.
func (s *Server) dispatchNotifications(payload *pb.CbomTelemetryPayload, tenant string) {
	ctx := context.Background()
	hostname := ""
	if asset, err := s.store.AgentByID(ctx, payload.HostUuid); err == nil && asset != nil {
		hostname = asset.Hostname
	}
	for _, f := range payload.Findings {
		if f.Severity < 5 {
			continue
		}
		alert := notify.Alert{
			Title:       f.Title,
			Severity:    int(f.Severity),
			Hostname:    hostname,
			HostUUID:    payload.HostUuid,
			Algorithm:   f.Algorithm,
			FindingID:   f.FindingId,
			Description: f.Description,
			PolicyRule:  f.PolicyRuleId,
			TenantID:    tenant,
		}
		s.notifier.Notify(ctx, alert)
		notify.Dispatch(ctx, s.store, tenant, alert, nil, nil)
	}
}

// hasCriticalFindings checks if a payload contains any critical-severity findings.
func hasCriticalFindings(payload *pb.CbomTelemetryPayload) bool {
	for _, f := range payload.Findings {
		if f.Severity >= 5 {
			return true
		}
	}
	return false
}
