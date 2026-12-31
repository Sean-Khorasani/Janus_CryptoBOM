package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pb "github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

type agentEndpointsMockStore struct {
	handlerMockStore
	scanConfig *store.AgentScanConfig
	commands   []*pb.MigrationCommand
	drainErr   error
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
