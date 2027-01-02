package httpapi

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type agentlessMockStore struct {
	store.Store
	credentials map[string]map[string]*store.AgentlessCredential
	targets     map[string]map[string]*store.AgentlessTarget
	schedules   map[string]map[string]*store.AgentlessSchedule
	jobs        map[string]*store.AgentlessScanJob
	jobOrder    []string
	audits      []store.AuditLog
}

func newAgentlessMockStore() *agentlessMockStore {
	return &agentlessMockStore{
		credentials: map[string]map[string]*store.AgentlessCredential{},
		targets:     map[string]map[string]*store.AgentlessTarget{},
		schedules:   map[string]map[string]*store.AgentlessSchedule{},
		jobs:        map[string]*store.AgentlessScanJob{},
	}
}

func (m *agentlessMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func cloneCredential(c *store.AgentlessCredential) *store.AgentlessCredential {
	if c == nil {
		return nil
	}
	cp := *c
	cp.SecretConfigured = cp.SecretCiphertext != ""
	cp.PassphraseConfigured = cp.PassphraseCiphertext != ""
	return &cp
}

func (m *agentlessMockStore) ListAgentlessCredentialsForTenant(_ context.Context, tenantID string) ([]store.AgentlessCredential, error) {
	out := []store.AgentlessCredential{}
	for _, c := range m.credentials[tenantID] {
		out = append(out, *cloneCredential(c))
	}
	return out, nil
}

func (m *agentlessMockStore) GetAgentlessCredentialForTenant(_ context.Context, tenantID, credentialID string) (*store.AgentlessCredential, error) {
	c, ok := m.credentials[tenantID][credentialID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return cloneCredential(c), nil
}

func (m *agentlessMockStore) UpsertAgentlessCredentialForTenant(_ context.Context, tenantID string, c *store.AgentlessCredential) error {
	if m.credentials[tenantID] == nil {
		m.credentials[tenantID] = map[string]*store.AgentlessCredential{}
	}
	if existing, ok := m.credentials[tenantID][c.CredentialID]; ok {
		c.CreatedAt, c.CreatedBy = existing.CreatedAt, existing.CreatedBy
	} else {
		if c.CredentialID == "" {
			c.CredentialID = uuid.NewString()
		}
		c.CreatedAt = time.Now().UTC()
	}
	c.UpdatedAt = time.Now().UTC()
	c.TenantID = tenantID
	cp := *c
	m.credentials[tenantID][c.CredentialID] = &cp
	return nil
}

func (m *agentlessMockStore) DeleteAgentlessCredentialForTenant(_ context.Context, tenantID, credentialID string) (bool, error) {
	if _, ok := m.credentials[tenantID][credentialID]; !ok {
		return false, nil
	}
	delete(m.credentials[tenantID], credentialID)
	for _, t := range m.targets[tenantID] {
		if t.CredentialID == credentialID {
			t.CredentialID = ""
		}
	}
	return true, nil
}

func (m *agentlessMockStore) withLastScan(t *store.AgentlessTarget) *store.AgentlessTarget {
	cp := *t
	for i := len(m.jobOrder) - 1; i >= 0; i-- {
		j := m.jobs[m.jobOrder[i]]
		if j != nil && j.TenantID == t.TenantID && j.TargetID == t.TargetID {
			at := j.CreatedAt
			cp.LastScanAt = &at
			cp.LastScanStatus = j.Status
			break
		}
	}
	return &cp
}

func (m *agentlessMockStore) ListAgentlessTargetsForTenant(_ context.Context, tenantID string) ([]store.AgentlessTarget, error) {
	out := []store.AgentlessTarget{}
	for _, t := range m.targets[tenantID] {
		out = append(out, *m.withLastScan(t))
	}
	return out, nil
}

func (m *agentlessMockStore) GetAgentlessTargetForTenant(_ context.Context, tenantID, targetID string) (*store.AgentlessTarget, error) {
	t, ok := m.targets[tenantID][targetID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return m.withLastScan(t), nil
}

func (m *agentlessMockStore) UpsertAgentlessTargetForTenant(_ context.Context, tenantID string, t *store.AgentlessTarget) error {
	if m.targets[tenantID] == nil {
		m.targets[tenantID] = map[string]*store.AgentlessTarget{}
	}
	if existing, ok := m.targets[tenantID][t.TargetID]; ok {
		t.CreatedAt, t.CreatedBy = existing.CreatedAt, existing.CreatedBy
	} else {
		if t.TargetID == "" {
			t.TargetID = uuid.NewString()
		}
		t.CreatedAt = time.Now().UTC()
	}
	t.UpdatedAt = time.Now().UTC()
	t.TenantID = tenantID
	cp := *t
	m.targets[tenantID][t.TargetID] = &cp
	return nil
}

func (m *agentlessMockStore) DeleteAgentlessTargetForTenant(_ context.Context, tenantID, targetID string) (bool, error) {
	if _, ok := m.targets[tenantID][targetID]; !ok {
		return false, nil
	}
	delete(m.targets[tenantID], targetID)
	return true, nil
}

func cloneSchedule(s *store.AgentlessSchedule) *store.AgentlessSchedule {
	if s == nil {
		return nil
	}
	cp := *s
	cp.TargetIDs = append([]string(nil), s.TargetIDs...)
	return &cp
}

func (m *agentlessMockStore) ListAgentlessSchedulesForTenant(_ context.Context, tenantID string) ([]store.AgentlessSchedule, error) {
	out := []store.AgentlessSchedule{}
	for _, s := range m.schedules[tenantID] {
		out = append(out, *cloneSchedule(s))
	}
	return out, nil
}

func (m *agentlessMockStore) GetAgentlessScheduleForTenant(_ context.Context, tenantID, scheduleID string) (*store.AgentlessSchedule, error) {
	s, ok := m.schedules[tenantID][scheduleID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return cloneSchedule(s), nil
}

func (m *agentlessMockStore) UpsertAgentlessScheduleForTenant(_ context.Context, tenantID string, s *store.AgentlessSchedule) error {
	if m.schedules[tenantID] == nil {
		m.schedules[tenantID] = map[string]*store.AgentlessSchedule{}
	}
	if existing, ok := m.schedules[tenantID][s.ScheduleID]; ok {
		s.CreatedAt, s.CreatedBy, s.LastRunAt = existing.CreatedAt, existing.CreatedBy, existing.LastRunAt
	} else {
		if s.ScheduleID == "" {
			s.ScheduleID = uuid.NewString()
		}
		s.CreatedAt = time.Now().UTC()
	}
	s.UpdatedAt = time.Now().UTC()
	s.TenantID = tenantID
	m.schedules[tenantID][s.ScheduleID] = cloneSchedule(s)
	return nil
}

func (m *agentlessMockStore) DeleteAgentlessScheduleForTenant(_ context.Context, tenantID, scheduleID string) (bool, error) {
	if _, ok := m.schedules[tenantID][scheduleID]; !ok {
		return false, nil
	}
	delete(m.schedules[tenantID], scheduleID)
	return true, nil
}

func (m *agentlessMockStore) CreateAgentlessScanJob(_ context.Context, tenantID string, j *store.AgentlessScanJob) error {
	if j.JobID == "" {
		j.JobID = uuid.NewString()
	}
	if j.Status == "" {
		j.Status = "queued"
	}
	j.TenantID = tenantID
	j.CreatedAt = time.Now().UTC()
	cp := *j
	m.jobs[j.JobID] = &cp
	m.jobOrder = append(m.jobOrder, j.JobID)
	return nil
}

func (m *agentlessMockStore) ListAgentlessScanJobsForTenant(_ context.Context, tenantID string, limit int) ([]store.AgentlessScanJob, error) {
	out := []store.AgentlessScanJob{}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	for i := len(m.jobOrder) - 1; i >= 0 && len(out) < limit; i-- {
		j := m.jobs[m.jobOrder[i]]
		if j == nil || j.TenantID != tenantID {
			continue
		}
		cp := *j
		if t, ok := m.targets[tenantID][j.TargetID]; ok {
			cp.TargetName, cp.Address = t.Name, t.Address
		}
		out = append(out, cp)
	}
	return out, nil
}

func (m *agentlessMockStore) GetAgentlessScanJobForTenant(_ context.Context, tenantID, jobID string) (*store.AgentlessScanJob, error) {
	j, ok := m.jobs[jobID]
	if !ok || j.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	cp := *j
	if t, ok := m.targets[tenantID][j.TargetID]; ok {
		cp.TargetName, cp.Address = t.Name, t.Address
	}
	return &cp, nil
}

func (m *agentlessMockStore) RunDueAgentlessSchedules(_ context.Context, now time.Time) (int, error) {
	created := 0
	for _, schedules := range m.schedules {
		for _, s := range schedules {
			if !s.Enabled || s.NextRunAt == nil || s.NextRunAt.After(now) {
				continue
			}
			for _, targetID := range s.TargetIDs {
				t, ok := m.targets[s.TenantID][targetID]
				if !ok || !t.Enabled {
					continue
				}
				job := &store.AgentlessScanJob{
					JobID: uuid.NewString(), TenantID: s.TenantID, ScheduleID: s.ScheduleID,
					TargetID: targetID, TargetName: t.Name, Address: t.Address,
					Status: "queued", Command: agentlessJobCommand, RequestedBy: "schedule", CreatedAt: now,
				}
				cp := *job
				m.jobs[job.JobID] = &cp
				m.jobOrder = append(m.jobOrder, job.JobID)
				created++
			}
			last := now
			next := now.Add(time.Duration(s.IntervalMinutes) * time.Minute)
			s.LastRunAt = &last
			s.NextRunAt = &next
			s.UpdatedAt = now
		}
	}
	return created, nil
}

func (m *agentlessMockStore) ClaimNextAgentlessJob(_ context.Context) (*store.AgentlessScanJob, error) {
	var chosen *store.AgentlessScanJob
	for _, id := range m.jobOrder {
		j := m.jobs[id]
		if j == nil || j.Status != "queued" {
			continue
		}
		if chosen == nil || j.CreatedAt.Before(chosen.CreatedAt) ||
			(j.CreatedAt.Equal(chosen.CreatedAt) && j.JobID < chosen.JobID) {
			chosen = j
		}
	}
	if chosen == nil {
		return nil, nil
	}
	now := time.Now().UTC()
	chosen.Status = "running"
	chosen.StartedAt = &now
	cp := *chosen
	return &cp, nil
}

func (m *agentlessMockStore) FinishAgentlessJob(_ context.Context, jobID, status, output, errMsg string) error {
	j, ok := m.jobs[jobID]
	if !ok || j.Status != "running" {
		return nil
	}
	now := time.Now().UTC()
	j.Status, j.Output, j.Error, j.FinishedAt = status, output, errMsg, &now
	return nil
}

func newAgentlessTestAPI(st *agentlessMockStore) *API {
	return &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("agentless-test-signing-key-01234567")},
	}
}

func testAgentlessPrivateKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "agentless-test")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestAgentlessCredentialVaultAndTargetValidation(t *testing.T) {
	st := newAgentlessMockStore()
	api := newAgentlessTestAPI(st)
	do := func(method, path, body, user, role, tenant string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := iamCtxRequest(method, path, body, user, role, tenant)
		switch {
		case strings.HasPrefix(path, "/api/fleet/agentless/credentials"):
			api.fleetAgentlessCredentials(rec, req)
		case strings.HasPrefix(path, "/api/fleet/agentless/targets"):
			api.fleetAgentlessTargets(rec, req)
		default:
			t.Fatalf("unexpected path %s", path)
		}
		return rec
	}

	// Authentication/role gate and credential validation.
	if rec := do(http.MethodPost, "/api/fleet/agentless/credentials", `{"name":"x"}`, "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer credential create = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/fleet/agentless/credentials", `{bad`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON = %d %s", rec.Code, rec.Body.String())
	}
	plainSecret := strings.Join([]string{"agentless", "test", "pw"}, "-")
	baseCred := func(patch map[string]any) string {
		body := map[string]any{"name": "edge-ssh", "auth_type": "ssh_password", "username": "scan", "secret": plainSecret}
		for k, v := range patch {
			body[k] = v
		}
		return mustJSON(t, body)
	}
	for _, tc := range []struct{ body, msg string }{
		{baseCred(map[string]any{"auth_type": "telnet"}), "auth_type must be"},
		{baseCred(map[string]any{"secret": ""}), "secret is required"},
		{baseCred(map[string]any{"username": "bad user"}), "username is required"},
		{baseCred(map[string]any{"name": ""}), "name is required"},
		{baseCred(map[string]any{"auth_type": "ssh_private_key", "secret": "not-a-key"}), "not a valid SSH private key"},
	} {
		if rec := do(http.MethodPost, "/api/fleet/agentless/credentials", tc.body, "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.msg) {
			t.Fatalf("credential validation %s = %d %s", tc.body, rec.Code, rec.Body.String())
		}
	}

	rec := do(http.MethodPost, "/api/fleet/agentless/credentials", baseCred(nil), "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("create credential = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), plainSecret) || strings.Contains(rec.Body.String(), "secret_ciphertext") {
		t.Fatalf("credential response leaked secret material: %s", rec.Body.String())
	}
	var created store.AgentlessCredential
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.CredentialID == "" || created.Name != "edge-ssh" || created.AuthType != "ssh_password" ||
		!created.SecretConfigured || created.PassphraseConfigured || created.CreatedBy != "op-a" {
		t.Fatalf("created credential = %+v", created)
	}
	stored := st.credentials["tenant-a"][created.CredentialID]
	if stored == nil || stored.SecretCiphertext == plainSecret || strings.Contains(stored.SecretCiphertext, plainSecret) {
		t.Fatalf("stored credential not encrypted: %+v", stored)
	}
	if decrypted, err := api.decryptTenantField(context.Background(), "tenant-a", stored.SecretCiphertext); err != nil || decrypted != plainSecret {
		t.Fatalf("decrypt stored secret = %q err=%v", decrypted, err)
	}

	// Duplicate names are rejected case-insensitively; tenant isolation holds.
	if rec := do(http.MethodPost, "/api/fleet/agentless/credentials", baseCred(map[string]any{"name": "EDGE-SSH"}), "op-a", "operator", "tenant-a"); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate credential = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/fleet/agentless/credentials", baseCred(nil), "op-b", "operator", "tenant-b"); rec.Code != http.StatusOK {
		t.Fatalf("tenant-b credential = %d %s", rec.Code, rec.Body.String())
	}

	// Update preserves the secret when blank and can set/clear a passphrase.
	updateBody := mustJSON(t, map[string]any{
		"credential_id": created.CredentialID, "name": "edge-ssh", "auth_type": "ssh_password",
		"username": "scan2", "secret": "", "passphrase": "phrase-one",
	})
	rec = do(http.MethodPost, "/api/fleet/agentless/credentials", updateBody, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("update credential = %d %s", rec.Code, rec.Body.String())
	}
	var updated store.AgentlessCredential
	_ = json.Unmarshal(rec.Body.Bytes(), &updated)
	if updated.Username != "scan2" || !updated.PassphraseConfigured || !updated.SecretConfigured {
		t.Fatalf("updated credential = %+v", updated)
	}
	if decrypted, err := api.decryptTenantField(context.Background(), "tenant-a", st.credentials["tenant-a"][created.CredentialID].SecretCiphertext); err != nil || decrypted != plainSecret {
		t.Fatalf("secret not preserved on blank update: %q err=%v", decrypted, err)
	}
	clearBody := mustJSON(t, map[string]any{
		"credential_id": created.CredentialID, "name": "edge-ssh", "auth_type": "ssh_password",
		"username": "scan2", "secret": "", "clear_passphrase": true,
	})
	rec = do(http.MethodPost, "/api/fleet/agentless/credentials", clearBody, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"passphrase_configured":true`) {
		t.Fatalf("clear passphrase = %d %s", rec.Code, rec.Body.String())
	}

	// Private key credentials validate key material at save time.
	keyPEM := testAgentlessPrivateKey(t)
	keyBody := mustJSON(t, map[string]any{
		"name": "key-cred", "auth_type": "ssh_private_key", "username": "root", "secret": keyPEM,
	})
	rec = do(http.MethodPost, "/api/fleet/agentless/credentials", keyBody, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("private key credential = %d %s", rec.Code, rec.Body.String())
	}
	var keyCred store.AgentlessCredential
	_ = json.Unmarshal(rec.Body.Bytes(), &keyCred)

	// List is tenant-scoped and censored; delete enforces tenant ownership.
	rec = do(http.MethodGet, "/api/fleet/agentless/credentials", "", "viewer-a", "viewer", "tenant-a")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "2" || strings.Contains(rec.Body.String(), plainSecret) {
		t.Fatalf("list credentials = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/credentials", "", "viewer-b", "viewer", "tenant-b"); rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("tenant-b list = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodDelete, "/api/fleet/agentless/credentials", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("delete without id = %d", rec.Code)
	}
	if rec := do(http.MethodDelete, "/api/fleet/agentless/credentials?id="+created.CredentialID, "", "op-b", "operator", "tenant-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d", rec.Code)
	}
	// Make a target first so credential deletion also verifies target credential clearing.
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	targetBody := func(patch map[string]any) string {
		body := map[string]any{
			"name": "edge-1", "address": "192.0.2.10", "port": 2222, "protocol": "ssh",
			"credential_id": keyCred.CredentialID, "host_key_fingerprint": fp,
		}
		for k, v := range patch {
			body[k] = v
		}
		return mustJSON(t, body)
	}
	for _, tc := range []struct{ body, msg string }{
		{targetBody(map[string]any{"address": "https://192.0.2.10"}), "bare hostname or IP"},
		{targetBody(map[string]any{"address": "192.0.2.10:22"}), "must not include a port"},
		{targetBody(map[string]any{"address": "bad host"}), "bare hostname or IP"},
		{targetBody(map[string]any{"port": 70000}), "port must be between"},
		{targetBody(map[string]any{"protocol": "winrm"}), "protocol must be ssh"},
		{targetBody(map[string]any{"credential_id": ""}), "credential_id is required"},
		{targetBody(map[string]any{"credential_id": "00000000-0000-0000-0000-000000000000"}), "must reference a credential"},
		{targetBody(map[string]any{"host_key_fingerprint": "SHA256:short"}), "host_key_fingerprint must be"},
		{targetBody(map[string]any{"host_key_fingerprint": ""}), "host_key_fingerprint is required"},
		{targetBody(map[string]any{"name": ""}), "name is required"},
	} {
		if rec := do(http.MethodPost, "/api/fleet/agentless/targets", tc.body, "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.msg) {
			t.Fatalf("target validation %s = %d %s", tc.body, rec.Code, rec.Body.String())
		}
	}
	if rec := do(http.MethodPost, "/api/fleet/agentless/targets", targetBody(nil), "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer target create = %d", rec.Code)
	}
	rec = do(http.MethodPost, "/api/fleet/agentless/targets", targetBody(nil), "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("create target = %d %s", rec.Code, rec.Body.String())
	}
	var target store.AgentlessTarget
	_ = json.Unmarshal(rec.Body.Bytes(), &target)
	if target.TargetID == "" || target.Name != "edge-1" || target.Address != "192.0.2.10" || target.Port != 2222 ||
		target.Protocol != "ssh" || target.CredentialID != keyCred.CredentialID || !target.Enabled ||
		target.HostKeyFingerprint != fp {
		t.Fatalf("created target = %+v", target)
	}
	if rec := do(http.MethodPost, "/api/fleet/agentless/targets", targetBody(map[string]any{"name": "EDGE-1"}), "op-a", "operator", "tenant-a"); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate target = %d %s", rec.Code, rec.Body.String())
	}
	// Update target: disable it and normalize an upper-case hex fingerprint.
	hexFP := strings.Repeat("AB", 32)
	updateTarget := mustJSON(t, map[string]any{
		"target_id": target.TargetID, "name": "edge-1", "address": "edge-1.example.test",
		"port": 22, "protocol": "ssh", "credential_id": keyCred.CredentialID,
		"host_key_fingerprint": hexFP, "enabled": false,
	})
	rec = do(http.MethodPost, "/api/fleet/agentless/targets", updateTarget, "op-a", "operator", "tenant-a")
	var updatedTarget store.AgentlessTarget
	_ = json.Unmarshal(rec.Body.Bytes(), &updatedTarget)
	if rec.Code != http.StatusOK || updatedTarget.Enabled || updatedTarget.Port != 22 ||
		updatedTarget.HostKeyFingerprint != strings.ToLower(hexFP) {
		t.Fatalf("updated target = %d %+v", rec.Code, updatedTarget)
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/targets", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("list targets = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/targets", "", "viewer-b", "viewer", "tenant-b"); rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("tenant-b targets = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodDelete, "/api/fleet/agentless/targets?id="+target.TargetID, "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete target = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodDelete, "/api/fleet/agentless/targets?id="+target.TargetID, "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing target = %d", rec.Code)
	}
	if rec := do(http.MethodDelete, "/api/fleet/agentless/credentials?id="+keyCred.CredentialID, "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete credential = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodDelete, "/api/fleet/agentless/credentials?id="+keyCred.CredentialID, "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing credential = %d", rec.Code)
	}

	// Audit trail records lifecycle without secret material.
	joined := ""
	for _, al := range st.audits {
		joined += al.Action + " " + al.Details + "\n"
	}
	for _, want := range []string{"AGENTLESS_CREDENTIAL_SAVE", "AGENTLESS_CREDENTIAL_DELETE", "AGENTLESS_TARGET_SAVE", "AGENTLESS_TARGET_DELETE"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing audit %s in %s", want, joined)
		}
	}
	if strings.Contains(joined, plainSecret) {
		t.Fatal("audit log leaked credential secret")
	}
}

func seedAgentlessCredential(t *testing.T, api *API, st *agentlessMockStore, tenant, id, name, plainSecret string) {
	t.Helper()
	cipher, err := api.encryptTenantField(context.Background(), tenant, plainSecret)
	if err != nil {
		t.Fatal(err)
	}
	if st.credentials[tenant] == nil {
		st.credentials[tenant] = map[string]*store.AgentlessCredential{}
	}
	now := time.Now().UTC()
	st.credentials[tenant][id] = &store.AgentlessCredential{
		CredentialID: id, TenantID: tenant, Name: name, AuthType: "ssh_password",
		Username: "scan", SecretCiphertext: cipher, SecretConfigured: true,
		CreatedBy: "seed", CreatedAt: now, UpdatedAt: now,
	}
}

func seedAgentlessTarget(st *agentlessMockStore, tenant, id, name, address, credentialID string, enabled bool) {
	if st.targets[tenant] == nil {
		st.targets[tenant] = map[string]*store.AgentlessTarget{}
	}
	now := time.Now().UTC()
	st.targets[tenant][id] = &store.AgentlessTarget{
		TargetID: id, TenantID: tenant, Name: name, Address: address, Port: 22,
		Protocol: "ssh", CredentialID: credentialID,
		HostKeyFingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32)),
		Enabled:            enabled, CreatedBy: "seed", CreatedAt: now, UpdatedAt: now,
	}
}

type fakeAgentlessRunner struct {
	mu         sync.Mutex
	calls      int
	lastSecret string
	lastPass   string
	output     string
	err        error
}

func (f *fakeAgentlessRunner) Run(_ context.Context, target *store.AgentlessTarget, cred *store.AgentlessCredential, secret, passphrase string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastSecret, f.lastPass = secret, passphrase
	if f.err != nil {
		return "", f.err
	}
	return f.output + " target=" + target.Name + " auth=" + cred.AuthType, nil
}

func TestAgentlessScheduleScanOrchestrationAndWorker(t *testing.T) {
	st := newAgentlessMockStore()
	api := newAgentlessTestAPI(st)
	ctx := context.Background()
	const tenant = "tenant-a"
	plainSecret := strings.Join([]string{"worker", "test", "pw"}, "-")
	seedAgentlessCredential(t, api, st, tenant, "cred-1", "scan-cred", plainSecret)
	seedAgentlessTarget(st, tenant, "target-1", "edge-1", "192.0.2.10", "cred-1", true)
	seedAgentlessTarget(st, tenant, "target-2", "edge-2", "192.0.2.11", "cred-1", true)
	seedAgentlessTarget(st, tenant, "target-off", "edge-off", "192.0.2.12", "cred-1", false)

	do := func(method, path, body, user, role, userTenant string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := iamCtxRequest(method, path, body, user, role, userTenant)
		switch {
		case strings.HasPrefix(path, "/api/fleet/agentless/schedules"):
			api.fleetAgentlessSchedules(rec, req)
		case strings.HasPrefix(path, "/api/fleet/agentless/scans/"):
			api.fleetAgentlessScanByID(rec, req)
		case strings.HasPrefix(path, "/api/fleet/agentless/scans"):
			api.fleetAgentlessScans(rec, req)
		default:
			t.Fatalf("unexpected path %s", path)
		}
		return rec
	}

	// Schedule validation.
	if rec := do(http.MethodPost, "/api/fleet/agentless/schedules", `{"name":"x","target_ids":["target-1"]}`, "viewer-a", "viewer", tenant); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer schedule create = %d", rec.Code)
	}
	scheduleBody := func(patch map[string]any) string {
		body := map[string]any{"name": "nightly", "target_ids": []string{"target-1", "target-2"}, "interval_minutes": 30}
		for k, v := range patch {
			body[k] = v
		}
		return mustJSON(t, body)
	}
	for _, tc := range []struct{ body, msg string }{
		{scheduleBody(map[string]any{"name": ""}), "name is required"},
		{scheduleBody(map[string]any{"target_ids": []string{}}), "at least one target id"},
		{scheduleBody(map[string]any{"target_ids": []string{"missing"}}), "unknown target_ids entry: missing"},
		{scheduleBody(map[string]any{"target_ids": make([]string, maxAgentlessTargets+1)}), "at most 100 entries"},
		{scheduleBody(map[string]any{"interval_minutes": 4}), "interval_minutes must be between 5 and 10080"},
		{scheduleBody(map[string]any{"interval_minutes": 10081}), "interval_minutes must be between 5 and 10080"},
	} {
		if rec := do(http.MethodPost, "/api/fleet/agentless/schedules", tc.body, "op-a", "operator", tenant); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.msg) {
			t.Fatalf("schedule validation %s = %d %s", tc.body, rec.Code, rec.Body.String())
		}
	}
	rec := do(http.MethodPost, "/api/fleet/agentless/schedules", scheduleBody(map[string]any{"target_ids": []string{"target-1", "target-1", "target-2"}}), "op-a", "operator", tenant)
	if rec.Code != http.StatusOK {
		t.Fatalf("create schedule = %d %s", rec.Code, rec.Body.String())
	}
	var sched store.AgentlessSchedule
	_ = json.Unmarshal(rec.Body.Bytes(), &sched)
	if sched.ScheduleID == "" || sched.Name != "nightly" || sched.IntervalMinutes != 30 || !sched.Enabled ||
		len(sched.TargetIDs) != 2 || sched.NextRunAt == nil || sched.LastRunAt != nil {
		t.Fatalf("created schedule = %+v", sched)
	}
	if rec := do(http.MethodPost, "/api/fleet/agentless/schedules", scheduleBody(map[string]any{"name": "NIGHTLY"}), "op-a", "operator", tenant); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate schedule = %d %s", rec.Code, rec.Body.String())
	}
	updateSched := mustJSON(t, map[string]any{"schedule_id": sched.ScheduleID, "name": "nightly", "enabled": false, "target_ids": []string{"target-1"}})
	rec = do(http.MethodPost, "/api/fleet/agentless/schedules", updateSched, "op-a", "operator", tenant)
	var updatedSched store.AgentlessSchedule
	_ = json.Unmarshal(rec.Body.Bytes(), &updatedSched)
	if rec.Code != http.StatusOK || updatedSched.Enabled || len(updatedSched.TargetIDs) != 1 ||
		updatedSched.IntervalMinutes != 30 || updatedSched.NextRunAt == nil {
		t.Fatalf("updated schedule = %d %+v", rec.Code, updatedSched)
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/schedules", "", "viewer-a", "viewer", tenant); rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("list schedules = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/schedules", "", "viewer-b", "viewer", "tenant-b"); rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("tenant-b schedules = %d %s", rec.Code, rec.Body.String())
	}

	// Run-now scan requests validate target state and create durable jobs.
	if rec := do(http.MethodPost, "/api/fleet/agentless/scans", `{"target_id":"target-1"}`, "viewer-a", "viewer", tenant); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer scan = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/fleet/agentless/scans", `{"target_id":""}`, "op-a", "operator", tenant); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty target = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/fleet/agentless/scans", `{"target_id":"missing"}`, "op-a", "operator", tenant); rec.Code != http.StatusNotFound {
		t.Fatalf("missing target scan = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/fleet/agentless/scans", `{"target_id":"target-off"}`, "op-a", "operator", tenant); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "target is disabled") {
		t.Fatalf("disabled target scan = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/fleet/agentless/scans", `{"target_id":"target-1"}`, "op-a", "operator", tenant)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("run scan = %d %s", rec.Code, rec.Body.String())
	}
	var runJob store.AgentlessScanJob
	_ = json.Unmarshal(rec.Body.Bytes(), &runJob)
	if runJob.JobID == "" || runJob.TargetID != "target-1" || runJob.Status != "queued" ||
		runJob.Command != "inventory" || runJob.RequestedBy != "op-a" {
		t.Fatalf("enqueued job = %+v", runJob)
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/scans?limit=0", "", "viewer-a", "viewer", tenant); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad limit = %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/scans", "", "viewer-a", "viewer", tenant); rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("list scans = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/scans/"+runJob.JobID, "", "viewer-a", "viewer", tenant); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), runJob.JobID) {
		t.Fatalf("get scan = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/scans/"+runJob.JobID, "", "viewer-b", "viewer", "tenant-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant scan = %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/fleet/agentless/scans/not-a-job", "", "viewer-a", "viewer", tenant); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown scan = %d", rec.Code)
	}

	// Due schedule enqueues one job per enabled target and advances next_run_at.
	due := st.schedules[tenant][sched.ScheduleID]
	due.Enabled = true
	due.TargetIDs = []string{"target-1", "target-2", "target-off"}
	due.IntervalMinutes = 30
	past := time.Now().UTC().Add(-time.Minute)
	due.NextRunAt = &past
	enqueued, err := api.ProcessDueAgentlessSchedules(ctx)
	if err != nil || enqueued != 2 {
		t.Fatalf("due schedule enqueue = %d err=%v", enqueued, err)
	}
	if due.LastRunAt == nil || due.NextRunAt == nil || !due.NextRunAt.After(time.Now().UTC()) {
		t.Fatalf("schedule not advanced: %+v", due)
	}
	if again, err := api.ProcessDueAgentlessSchedules(ctx); err != nil || again != 0 {
		t.Fatalf("second due enqueue = %d err=%v", again, err)
	}

	// Worker decrypts credentials, executes jobs and records output.
	runner := &fakeAgentlessRunner{output: "hostname=sim\nopenssl=OpenSSL"}
	api.agentlessRunner = runner
	processed, err := api.ProcessAgentlessJobs(ctx)
	if err != nil || processed != 3 {
		t.Fatalf("process jobs = %d err=%v", processed, err)
	}
	if runner.calls != 3 || runner.lastSecret != plainSecret {
		t.Fatalf("runner calls=%d secret=%q", runner.calls, runner.lastSecret)
	}
	jobs, _ := st.ListAgentlessScanJobsForTenant(ctx, tenant, 50)
	if len(jobs) != 3 {
		t.Fatalf("jobs = %+v", jobs)
	}
	for _, job := range jobs {
		if job.Status != "completed" || !strings.Contains(job.Output, "hostname=sim") ||
			!strings.Contains(job.Output, "target=") || job.StartedAt == nil || job.FinishedAt == nil || job.Error != "" {
			t.Fatalf("completed job = %+v", job)
		}
		if job.RequestedBy == "schedule" && job.ScheduleID != sched.ScheduleID {
			t.Fatalf("scheduled job missing schedule id: %+v", job)
		}
	}

	// Runner failures are recorded with a sanitized single-line error.
	rec = do(http.MethodPost, "/api/fleet/agentless/scans", `{"target_id":"target-2"}`, "op-a", "operator", tenant)
	var failJob store.AgentlessScanJob
	_ = json.Unmarshal(rec.Body.Bytes(), &failJob)
	runner.err = errors.New("connect failed\nline2\twith detail")
	processed, err = api.ProcessAgentlessJobs(ctx)
	if err != nil || processed != 1 {
		t.Fatalf("process failing job = %d err=%v", processed, err)
	}
	failed, _ := st.GetAgentlessScanJobForTenant(ctx, tenant, failJob.JobID)
	if failed == nil || failed.Status != "failed" || failed.Output != "" ||
		strings.ContainsAny(failed.Error, "\n\t") || !strings.Contains(failed.Error, "connect failed line2 with detail") {
		t.Fatalf("failed job = %+v", failed)
	}

	// Jobs for disabled/missing-credential targets fail closed in the worker.
	runner.err = nil
	disabledJob := &store.AgentlessScanJob{TargetID: "target-off", Status: "queued", Command: "inventory", RequestedBy: "test"}
	if err := st.CreateAgentlessScanJob(ctx, tenant, disabledJob); err != nil {
		t.Fatal(err)
	}
	seedAgentlessTarget(st, tenant, "target-nocred", "edge-nocred", "192.0.2.13", "", true)
	noCredJob := &store.AgentlessScanJob{TargetID: "target-nocred", Status: "queued", Command: "inventory", RequestedBy: "test"}
	if err := st.CreateAgentlessScanJob(ctx, tenant, noCredJob); err != nil {
		t.Fatal(err)
	}
	if processed, err := api.ProcessAgentlessJobs(ctx); err != nil || processed != 2 {
		t.Fatalf("process invalid jobs = %d err=%v", processed, err)
	}
	gotDisabled, _ := st.GetAgentlessScanJobForTenant(ctx, tenant, disabledJob.JobID)
	gotNoCred, _ := st.GetAgentlessScanJobForTenant(ctx, tenant, noCredJob.JobID)
	if gotDisabled.Status != "failed" || !strings.Contains(gotDisabled.Error, "target is disabled") {
		t.Fatalf("disabled target job = %+v", gotDisabled)
	}
	if gotNoCred.Status != "failed" || !strings.Contains(gotNoCred.Error, "no credential assigned") {
		t.Fatalf("no-credential target job = %+v", gotNoCred)
	}

	// Schedule deletion and audit coverage.
	if rec := do(http.MethodDelete, "/api/fleet/agentless/schedules?id="+sched.ScheduleID, "", "op-a", "operator", tenant); rec.Code != http.StatusOK {
		t.Fatalf("delete schedule = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodDelete, "/api/fleet/agentless/schedules?id="+sched.ScheduleID, "", "op-a", "operator", tenant); rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing schedule = %d", rec.Code)
	}
	actions := map[string]bool{}
	for _, al := range st.audits {
		actions[al.Action] = true
		if strings.Contains(al.Details, plainSecret) {
			t.Fatal("audit leaked credential secret")
		}
	}
	for _, want := range []string{"AGENTLESS_SCHEDULE_SAVE", "AGENTLESS_SCHEDULE_DELETE", "AGENTLESS_SCAN_ENQUEUE"} {
		if !actions[want] {
			t.Fatalf("missing audit %s (have %v)", want, actions)
		}
	}
}
