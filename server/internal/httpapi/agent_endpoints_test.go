package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/crisis"
	pb "github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

type agentEndpointsMockStore struct {
	handlerMockStore
	scanConfig       *store.AgentScanConfig
	commands         []*pb.MigrationCommand
	drainErr         error
	claimed          bool
	ackedCommandID   string
	ackedSuccess     bool
	ackedOutput      string
	ackedConfigVer   int64
	ackedConfigError string
	updatedConfig    *store.AgentScanConfig
	deleted          bool
	audits           []*store.AuditLog
	redeemToken      *store.AgentEnrollmentToken
	redeemErr        error
	redeemedHash     string
	redeemedHost     string
	redeemedAgentID  string
	redeemedLabel    string
	pluginRegistry   map[string][]store.PluginRegistryEntry
	enqueuedCommands []*pb.MigrationCommand
	quarantined      bool
	quarantineReason string
	trafficBlocks    []crisis.TrafficBlock
}

func (m *agentEndpointsMockStore) ListActiveCrisisTrafficBlocks(_ context.Context, _ string) ([]crisis.TrafficBlock, error) {
	return append([]crisis.TrafficBlock(nil), m.trafficBlocks...), nil
}

func (m *agentEndpointsMockStore) ActiveAgentQuarantine(_ context.Context, _ string) (bool, string, error) {
	if !m.quarantined {
		return false, "", nil
	}
	return true, m.quarantineReason, nil
}

func (m *agentEndpointsMockStore) EnqueueAgentCommand(_ context.Context, cmd *pb.MigrationCommand) error {
	m.enqueuedCommands = append(m.enqueuedCommands, cmd)
	return nil
}

func (m *agentEndpointsMockStore) ListPluginRegistryForTenant(_ context.Context, tenantID string) ([]store.PluginRegistryEntry, error) {
	if m.pluginRegistry == nil {
		return nil, nil
	}
	return append([]store.PluginRegistryEntry(nil), m.pluginRegistry[tenantID]...), nil
}

func (m *agentEndpointsMockStore) UpdateAgentScanConfig(_ context.Context, cfg *store.AgentScanConfig) error {
	copyCfg := *cfg
	copyCfg.Version = 2
	m.updatedConfig = &copyCfg
	m.scanConfig = &copyCfg
	return nil
}

func (m *agentEndpointsMockStore) DeleteAgentScanConfig(_ context.Context, _ string) error {
	m.deleted = true
	return nil
}

func (m *agentEndpointsMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, al)
	return nil
}

func (m *agentEndpointsMockStore) RedeemAgentEnrollmentToken(_ context.Context, tokenHash, hostUUID, agentID, fallbackLabel string) (*store.AgentEnrollmentToken, error) {
	m.redeemedHash, m.redeemedHost, m.redeemedAgentID, m.redeemedLabel = tokenHash, hostUUID, agentID, fallbackLabel
	if m.redeemErr != nil {
		return nil, m.redeemErr
	}
	if m.redeemToken == nil {
		return nil, pgx.ErrNoRows
	}
	return m.redeemToken, nil
}

func (m *agentEndpointsMockStore) ClaimAgentCommands(_ context.Context, _ string) ([]*pb.MigrationCommand, error) {
	m.claimed = true
	return m.commands, m.drainErr
}

func (m *agentEndpointsMockStore) AckAgentCommand(_ context.Context, _ string, commandID string, success bool, output string) error {
	m.ackedCommandID, m.ackedSuccess, m.ackedOutput = commandID, success, output
	return nil
}

func (m *agentEndpointsMockStore) AckAgentScanConfig(_ context.Context, _ string, version int64, errMsg string) error {
	m.ackedConfigVer, m.ackedConfigError = version, errMsg
	return nil
}

func (m *agentEndpointsMockStore) GetAgentScanConfig(_ context.Context, hostUUID string) (*store.AgentScanConfig, error) {
	if m.scanConfig != nil {
		cfg := *m.scanConfig
		cfg.HostUUID = hostUUID
		return &cfg, nil
	}
	return &store.AgentScanConfig{
		HostUUID:            hostUUID,
		Configured:          false,
		ScanRoots:           []string{},
		ExcludeDirs:         []string{},
		IncludeExtensions:   []string{},
		ScanIntervalSeconds: 900,
		MaxFileBytes:        2097152,
		MaxBinaryBytes:      16777216,
		NetworkTargets:      []string{},
	}, nil
}

func (m *agentEndpointsMockStore) DrainAgentCommands(_ context.Context, _ string) ([]*pb.MigrationCommand, error) {
	return m.commands, m.drainErr
}

func TestAgentRemoteConfigReturnsPerAgentConfig(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	api.store = &agentEndpointsMockStore{scanConfig: &store.AgentScanConfig{
		HostUUID:            "host-1",
		Configured:          true,
		PolicyVersion:       "nist-pqc-2026",
		ScanRoots:           []string{`D:\src\app`},
		ExcludeDirs:         []string{".git", "node_modules"},
		IncludeExtensions:   []string{"rs", "go"},
		ScanIntervalSeconds: 300,
		MaxFileBytes:        1048576,
		MaxBinaryBytes:      8388608,
		NetworkTargets:      []string{"example.org:443"},
	}}
	req := httptest.NewRequest(http.MethodGet, "/api/agent/config?host_uuid=host-1", nil)
	rr := httptest.NewRecorder()
	api.agentRemoteConfig(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var cfg store.AgentScanConfig
	if err := json.NewDecoder(rr.Body).Decode(&cfg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !cfg.Configured || cfg.ScanRoots[0] != `D:\src\app` || cfg.ScanIntervalSeconds != 300 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

type agentPolicyMockStore struct {
	*agentEndpointsMockStore
	hostTenants     map[string]string
	states          map[string]string
	profiles        map[string]string
	trafficByTenant map[string][]crisis.TrafficBlock
}

func (m *agentPolicyMockStore) ListActiveCrisisTrafficBlocks(_ context.Context, tenantID string) ([]crisis.TrafficBlock, error) {
	if m.trafficByTenant != nil {
		return append([]crisis.TrafficBlock(nil), m.trafficByTenant[tenantID]...), nil
	}
	return m.agentEndpointsMockStore.ListActiveCrisisTrafficBlocks(context.Background(), tenantID)
}

func (m *agentPolicyMockStore) AssetTenant(_ context.Context, hostUUID string) (string, error) {
	return m.hostTenants[hostUUID], nil
}

func (m *agentPolicyMockStore) GetTenantPolicyState(_ context.Context, tenantID string) (*store.TenantPolicyState, error) {
	if v := m.states[tenantID]; v != "" {
		return &store.TenantPolicyState{TenantID: tenantID, ActiveVersion: v}, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *agentPolicyMockStore) GetTenantPolicyProfile(_ context.Context, tenantID, version string) (*store.TenantPolicyProfile, error) {
	if raw, ok := m.profiles[tenantID+"|"+version]; ok {
		return &store.TenantPolicyProfile{TenantID: tenantID, Version: version, ProfileJSON: raw}, nil
	}
	return nil, pgx.ErrNoRows
}

func TestAgentRemoteConfigIncludesActiveContainmentPolicy(t *testing.T) {
	st := &agentPolicyMockStore{
		agentEndpointsMockStore: &agentEndpointsMockStore{},
		hostTenants:             map[string]string{"host-1": "tenant-a", "host-2": "tenant-b"},
		states:                  map[string]string{"tenant-a": "crisis-plan-1", "tenant-b": "baseline-1"},
		profiles: map[string]string{
			"tenant-a|crisis-plan-1": `{"version":"crisis-plan-1","denied_algorithms":["RSA","ECDSA","RSA"]}`,
			"tenant-a|baseline-1":    `{"version":"baseline-1"}`,
			"tenant-b|baseline-1":    `{"version":"baseline-1"}`,
		},
	}
	api := &API{store: st}
	fetch := func(hostUUID string) store.AgentScanConfig {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/agent/config?host_uuid="+hostUUID, nil)
		rr := httptest.NewRecorder()
		api.agentRemoteConfig(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", hostUUID, rr.Code, rr.Body.String())
		}
		var cfg store.AgentScanConfig
		if err := json.NewDecoder(rr.Body).Decode(&cfg); err != nil {
			t.Fatalf("decode %s: %v", hostUUID, err)
		}
		return cfg
	}
	cfg := fetch("host-1")
	if cfg.Configured || cfg.PolicyVersion != "crisis-plan-1" || strings.Join(cfg.DeniedAlgorithms, ",") != "RSA,ECDSA" {
		t.Fatalf("tenant-a containment config = %+v", cfg)
	}
	other := fetch("host-2")
	if other.PolicyVersion != "baseline-1" || len(other.DeniedAlgorithms) != 0 {
		t.Fatalf("tenant-b policy leaked or wrong: %+v", other)
	}
	// Reverting the active profile clears the pushed deny list.
	st.states["tenant-a"] = "baseline-1"
	cleared := fetch("host-1")
	if cleared.PolicyVersion != "baseline-1" || len(cleared.DeniedAlgorithms) != 0 {
		t.Fatalf("cleared containment config = %+v", cleared)
	}
}

func TestAgentRemoteConfigPushesActiveTrafficBlocks(t *testing.T) {
	rules := []crisis.TrafficBlock{
		{CIDR: "203.0.113.9", Direction: "inbound", Protocol: "tcp", Port: 443},
	}
	st := &agentPolicyMockStore{
		agentEndpointsMockStore: &agentEndpointsMockStore{},
		hostTenants:             map[string]string{"host-1": "tenant-a", "host-2": "tenant-b"},
		states:                  map[string]string{},
		profiles:                map[string]string{},
		trafficByTenant:         map[string][]crisis.TrafficBlock{"tenant-a": rules},
	}
	api := &API{store: st}
	fetch := func(hostUUID string) store.AgentScanConfig {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/agent/config?host_uuid="+hostUUID, nil)
		rr := httptest.NewRecorder()
		api.agentRemoteConfig(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", hostUUID, rr.Code, rr.Body.String())
		}
		var cfg store.AgentScanConfig
		if err := json.NewDecoder(rr.Body).Decode(&cfg); err != nil {
			t.Fatalf("decode %s: %v", hostUUID, err)
		}
		return cfg
	}
	cfg := fetch("host-1")
	wantVersion := crisis.TrafficPolicyVersion(rules)
	if cfg.TrafficPolicyVersion != wantVersion || len(cfg.TrafficBlocks) != 1 ||
		cfg.TrafficBlocks[0].CIDR != "203.0.113.9/32" || cfg.TrafficBlocks[0].Direction != "inbound" ||
		cfg.TrafficBlocks[0].Protocol != "tcp" || cfg.TrafficBlocks[0].Port != 443 {
		t.Fatalf("traffic policy config = %+v, want version %s", cfg, wantVersion)
	}
	other := fetch("host-2")
	if other.TrafficPolicyVersion != crisis.TrafficPolicyNone || len(other.TrafficBlocks) != 0 {
		t.Fatalf("other tenant traffic policy leaked: %+v", other)
	}
	st.trafficByTenant["tenant-a"] = nil
	cleared := fetch("host-1")
	if cleared.TrafficPolicyVersion != crisis.TrafficPolicyNone || len(cleared.TrafficBlocks) != 0 {
		t.Fatalf("cleared traffic policy = %+v", cleared)
	}
}

func TestAgentRemoteConfigPushesQuarantineRuntimeContainment(t *testing.T) {
	m := &agentEndpointsMockStore{quarantined: true, quarantineReason: "suspicious process activity"}
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	fetch := func() store.AgentScanConfig {
		t.Helper()
		rr := httptest.NewRecorder()
		api.agentRemoteConfig(rr, httptest.NewRequest(http.MethodGet, "/api/agent/config?host_uuid=host-1", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
		}
		var cfg store.AgentScanConfig
		if err := json.NewDecoder(rr.Body).Decode(&cfg); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return cfg
	}
	cfg := fetch()
	if !cfg.Quarantined || cfg.QuarantineReason != "suspicious process activity" {
		t.Fatalf("quarantined remote config = %+v", cfg)
	}
	m.quarantined = false
	m.quarantineReason = ""
	cfg = fetch()
	if cfg.Quarantined || cfg.QuarantineReason != "" {
		t.Fatalf("released remote config = %+v", cfg)
	}
}

func TestAgentRemoteConfigUnconfiguredByDefault(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	api.store = &agentEndpointsMockStore{}
	req := httptest.NewRequest(http.MethodGet, "/api/agent/config?host_uuid=host-1", nil)
	rr := httptest.NewRecorder()
	api.agentRemoteConfig(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	var cfg store.AgentScanConfig
	if err := json.NewDecoder(rr.Body).Decode(&cfg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Configured {
		t.Fatal("configured = true for an agent with no saved config")
	}
}

func TestAgentRemoteConfigRequiresHostUUID(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	api.store = &agentEndpointsMockStore{}
	req := httptest.NewRequest(http.MethodGet, "/api/agent/config", nil)
	rr := httptest.NewRecorder()
	api.agentRemoteConfig(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestAgentRemoteConfigRejectsNonGET(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	api.store = &agentEndpointsMockStore{}
	req := httptest.NewRequest(http.MethodPost, "/api/agent/config?host_uuid=host-1", strings.NewReader("{}"))
	rr := httptest.NewRecorder()
	api.agentRemoteConfig(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rr.Code)
	}
}

func TestAgentScanCommandNoContentWhenEmpty(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	api.store = &agentEndpointsMockStore{}
	req := httptest.NewRequest(http.MethodGet, "/api/agent/scan-command?host_uuid=host-1", nil)
	rr := httptest.NewRecorder()
	api.agentScanCommand(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rr.Code)
	}
}

func TestAgentScanCommandOKWhenQueued(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	api.store = &agentEndpointsMockStore{commands: []*pb.MigrationCommand{{
		CommandId:        "cmd-1",
		HostUuid:         "host-1",
		TargetService:    "janus-agent",
		MigrationProfile: "scan-now",
	}}}
	req := httptest.NewRequest(http.MethodGet, "/api/agent/scan-command?host_uuid=host-1", nil)
	rr := httptest.NewRecorder()
	api.agentScanCommand(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "scan-now") {
		t.Fatalf("body missing command: %s", rr.Body.String())
	}
}

func TestAgentScanCommandRequiresHostUUID(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	api.store = &agentEndpointsMockStore{}
	req := httptest.NewRequest(http.MethodGet, "/api/agent/scan-command", nil)
	rr := httptest.NewRecorder()
	api.agentScanCommand(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestAgentScanCommandClaimsCommands(t *testing.T) {
	m := &agentEndpointsMockStore{commands: []*pb.MigrationCommand{{
		CommandId:        "cmd-1",
		HostUuid:         "host-1",
		TargetService:    "janus-agent",
		MigrationProfile: "scan-target",
		ConfigPath:       "/srv/app",
	}}}
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	rr := httptest.NewRecorder()
	api.agentScanCommand(rr, httptest.NewRequest(http.MethodGet, "/api/agent/scan-command?host_uuid=host-1", nil))
	if rr.Code != http.StatusOK || !m.claimed {
		t.Fatalf("status=%d claimed=%v", rr.Code, m.claimed)
	}
	if !strings.Contains(rr.Body.String(), "scan-target") || !strings.Contains(rr.Body.String(), "/srv/app") {
		t.Fatalf("body = %s", rr.Body.String())
	}
}

func TestAgentCommandAckRecordsOutcome(t *testing.T) {
	m := &agentEndpointsMockStore{}
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	body := `{"command_id":"cmd-1","success":true,"output":"Scan paused"}`
	rr := httptest.NewRecorder()
	api.agentCommandAck(rr, httptest.NewRequest(http.MethodPost, "/api/agent/command-ack?host_uuid=host-1", strings.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	if m.ackedCommandID != "cmd-1" || !m.ackedSuccess || m.ackedOutput != "Scan paused" {
		t.Fatalf("ack = %q %v %q", m.ackedCommandID, m.ackedSuccess, m.ackedOutput)
	}
}

func TestAgentCommandAckValidatesHostAndID(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	api.store = &agentEndpointsMockStore{}
	rr := httptest.NewRecorder()
	api.agentCommandAck(rr, httptest.NewRequest(http.MethodPost, "/api/agent/command-ack", strings.NewReader(`{"command_id":"c"}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("missing host status = %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	api.agentCommandAck(rr, httptest.NewRequest(http.MethodPost, "/api/agent/command-ack?host_uuid=h", strings.NewReader(`{"success":true}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("missing command_id status = %d", rr.Code)
	}
}

func TestAgentConfigAckRecordsVersionAndError(t *testing.T) {
	m := &agentEndpointsMockStore{}
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	body := `{"version":4,"error":"scan_roots must not be empty"}`
	rr := httptest.NewRecorder()
	api.agentConfigAck(rr, httptest.NewRequest(http.MethodPost, "/api/agent/config-ack?host_uuid=host-1", strings.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	if m.ackedConfigVer != 4 || m.ackedConfigError != "scan_roots must not be empty" {
		t.Fatalf("config ack = %d %q", m.ackedConfigVer, m.ackedConfigError)
	}
	rr = httptest.NewRecorder()
	api.agentConfigAck(rr, httptest.NewRequest(http.MethodPost, "/api/agent/config-ack?host_uuid=host-1", strings.NewReader(`{"version":0}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("zero version status = %d", rr.Code)
	}
}

func TestAgentConfigRollbackAndVersionReturn(t *testing.T) {
	m := &agentEndpointsMockStore{}
	api := newTestAPI(&handlerMockStore{})
	api.store = m

	ctx := context.WithValue(context.Background(), RoleContextKey, "operator")
	ctx = context.WithValue(ctx, UserContextKey, "alice")

	body := `{"host_uuid":"host-1","configured":true,"scan_roots":["/srv/app"],"scan_interval_seconds":300}`
	req := httptest.NewRequest(http.MethodPut, "/api/agents/host-1/config", strings.NewReader(body)).WithContext(ctx)
	rr := httptest.NewRecorder()
	api.agentConfig(rr, req, "host-1")
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT status = %d: %s", rr.Code, rr.Body.String())
	}
	var updated store.AgentScanConfig
	if err := json.NewDecoder(rr.Body).Decode(&updated); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if updated.Version != 2 || m.updatedConfig == nil || m.updatedConfig.UpdatedBy != "alice" {
		t.Fatalf("stored version=%d updated=%+v body=%s", updated.Version, m.updatedConfig, rr.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/agents/host-1/config", nil).WithContext(ctx)
	rr = httptest.NewRecorder()
	api.agentConfig(rr, req, "host-1")
	if rr.Code != http.StatusOK || !m.deleted {
		t.Fatalf("DELETE status=%d deleted=%v body=%s", rr.Code, m.deleted, rr.Body.String())
	}
	if len(m.audits) != 2 || m.audits[0].Action != "AGENT_CONFIG_UPDATE" || m.audits[1].Action != "AGENT_CONFIG_ROLLBACK" {
		t.Fatalf("audits = %+v", m.audits)
	}

	viewerCtx := context.WithValue(context.Background(), RoleContextKey, "viewer")
	rr = httptest.NewRecorder()
	api.agentConfig(rr, httptest.NewRequest(http.MethodDelete, "/api/agents/host-1/config", nil).WithContext(viewerCtx), "host-1")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE status = %d, want 403", rr.Code)
	}
}

func TestAgentEnrollExchangesTokenForIdentity(t *testing.T) {
	m := &agentEndpointsMockStore{redeemToken: &store.AgentEnrollmentToken{
		TokenID: "tok-1", TenantID: "acme", Label: "", CreatedBy: "alice",
	}}
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	api.cfg.AgentKeyMaster = []byte("0123456789abcdef0123456789abcdef")
	token := strings.Repeat("a", 64)
	body := `{"enrollment_token":"` + token + `","host_uuid":"host-9","label":"web-01"}`
	rr := httptest.NewRecorder()
	api.agentEnroll(rr, httptest.NewRequest(http.MethodPost, "/api/agent/enroll", strings.NewReader(body)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	var resp map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["agent_id"] == "" || len(resp["agent_key"]) != 64 || resp["tenant_id"] != "acme" || resp["host_uuid"] != "host-9" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if resp["agent_id"] != m.redeemedAgentID || m.redeemedHost != "host-9" || m.redeemedLabel != "web-01" {
		t.Fatalf("store redeem args = %q %q %q", m.redeemedHost, m.redeemedAgentID, m.redeemedLabel)
	}
	if m.redeemedHash == token || m.redeemedHash == "" {
		t.Fatalf("token hash not derived correctly: %q", m.redeemedHash)
	}
	if len(m.audits) != 1 || m.audits[0].Action != "AGENT_ENROLLED" || m.audits[0].Username != "alice" {
		t.Fatalf("audits = %+v", m.audits)
	}
}

func TestAgentEnrollRejectsExpiredOrReusedToken(t *testing.T) {
	m := &agentEndpointsMockStore{redeemErr: pgx.ErrNoRows}
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	api.cfg.AgentKeyMaster = []byte("0123456789abcdef0123456789abcdef")
	body := `{"enrollment_token":"` + strings.Repeat("b", 64) + `","host_uuid":"host-9"}`
	rr := httptest.NewRecorder()
	api.agentEnroll(rr, httptest.NewRequest(http.MethodPost, "/api/agent/enroll", strings.NewReader(body)))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401: %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "b") && strings.Contains(rr.Body.String(), strings.Repeat("b", 10)) {
		t.Fatalf("response echoed token: %s", rr.Body.String())
	}
}

func TestAgentEnrollRequiresMasterAndValidation(t *testing.T) {
	m := &agentEndpointsMockStore{}
	api := newTestAPI(&handlerMockStore{})
	api.store = m
	body := `{"enrollment_token":"` + strings.Repeat("c", 64) + `","host_uuid":"host-9"}`
	rr := httptest.NewRecorder()
	api.agentEnroll(rr, httptest.NewRequest(http.MethodPost, "/api/agent/enroll", strings.NewReader(body)))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing master status = %d, want 503", rr.Code)
	}
	api.cfg.AgentKeyMaster = []byte("master-key-material-for-tests-123456")
	rr = httptest.NewRecorder()
	api.agentEnroll(rr, httptest.NewRequest(http.MethodPost, "/api/agent/enroll", strings.NewReader(`{"enrollment_token":"short","host_uuid":"h"}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("short token status = %d, want 400", rr.Code)
	}
	rr = httptest.NewRecorder()
	api.agentEnroll(rr, httptest.NewRequest(http.MethodGet, "/api/agent/enroll", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", rr.Code)
	}
}

func TestAuthMiddlewareAllowsAgentEnrollWithoutJWT(t *testing.T) {
	secret := []byte("test-signing-key-aaaaaaaaaaaaaaaa")
	reached := false
	guarded := AuthMiddleware(secret, secret, false, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	rr := httptest.NewRecorder()
	guarded.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/agent/enroll", strings.NewReader(`{}`)))
	if rr.Code != http.StatusOK || !reached {
		t.Fatalf("public enrollment status=%d reached=%v", rr.Code, reached)
	}
}

func TestAgentEnqueueRollbackCommand(t *testing.T) {
	m := &agentEndpointsMockStore{}
	api := &API{store: m}
	rec := httptest.NewRecorder()
	req := iamCtxRequest(http.MethodPost, "/api/agents/host-1/commands", `{"command":"rollback-upgrade"}`, "op-a", "operator", "tenant-a")
	api.agentEnqueueCommand(rec, req, "host-1")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if len(m.enqueuedCommands) != 1 {
		t.Fatalf("enqueued = %d", len(m.enqueuedCommands))
	}
	cmd := m.enqueuedCommands[0]
	if cmd.HostUuid != "host-1" || cmd.TargetService != "janus-agent" || cmd.MigrationProfile != "rollback-upgrade" {
		t.Fatalf("command = %+v", cmd)
	}
	if len(m.audits) != 1 || m.audits[0].Action != "AGENT_SCAN_CONTROL" || !strings.Contains(m.audits[0].Details, "command=rollback-upgrade") {
		t.Fatalf("audit = %+v", m.audits)
	}
	// Unsupported verbs are rejected and the error lists the rollback verb.
	rec = httptest.NewRecorder()
	req = iamCtxRequest(http.MethodPost, "/api/agents/host-1/commands", `{"command":"bogus"}`, "op-a", "operator", "tenant-a")
	api.agentEnqueueCommand(rec, req, "host-1")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "rollback-upgrade") {
		t.Fatalf("unsupported = %d: %s", rec.Code, rec.Body.String())
	}
}
