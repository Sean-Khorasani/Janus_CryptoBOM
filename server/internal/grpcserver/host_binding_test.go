package grpcserver

import (
	"context"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestAgentAllowedForHost(t *testing.T) {
	ctxMD := mdCtx("agent-1", "", "")
	// shared mode / no metadata remains allowed for legacy deployments
	if !(&Server{store: &agentAuthTestStore{}}).agentAllowedForHost(context.Background(), "host-1") {
		t.Fatal("no metadata should be allowed in shared mode")
	}
	allow := &Server{store: &agentAuthTestStore{cred: &store.AgentCredential{Status: "active", HostUUID: "host-1"}}}
	if !allow.agentAllowedForHost(ctxMD, "host-1") {
		t.Fatal("matching active credential should be allowed")
	}
	if allow.agentAllowedForHost(ctxMD, "host-2") {
		t.Fatal("mismatched host_uuid must be rejected")
	}
	revoked := &Server{store: &agentAuthTestStore{cred: &store.AgentCredential{Status: "revoked", HostUUID: "host-1"}}}
	if revoked.agentAllowedForHost(ctxMD, "host-1") {
		t.Fatal("revoked credential must be rejected")
	}
	unbound := &Server{store: &agentAuthTestStore{cred: &store.AgentCredential{Status: "active"}}}
	if unbound.agentAllowedForHost(ctxMD, "host-1") {
		t.Fatal("unbound credential must be rejected")
	}
}
