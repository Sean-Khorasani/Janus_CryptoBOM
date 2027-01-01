package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/janus-cbom/janus/server/internal/config"
)

func signManifestTest(key []byte, manifest string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(manifest))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestAgentUpgradeSignedManifestAndArtifacts(t *testing.T) {
	dir := t.TempDir()
	linuxContent := []byte("linux-agent-binary-v2")
	windowsContent := []byte("windows-agent-binary-v2")
	if err := os.WriteFile(filepath.Join(dir, "janus-agent-linux-amd64"), linuxContent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "janus-agent-windows-amd64.exe"), windowsContent, 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-artifact files are ignored.
	_ = os.WriteFile(filepath.Join(dir, "README.txt"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "janus-agent-linux-amd64.tmp"), []byte("x"), 0o644)

	key := []byte("0123456789abcdef0123456789abcdef")
	api := &API{
		store: &handlerMockStore{},
		cfg: config.Config{
			CommandSigningKey:  key,
			AgentUpdateDir:     dir,
			AgentUpdateVersion: "0.15.0",
		},
	}

	rec := httptest.NewRecorder()
	api.agentUpgradeInfo(rec, httptest.NewRequest(http.MethodGet, "/api/agent/upgrade", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("upgrade info: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		RecommendedVersion string                `json:"recommended_version"`
		AutoUpgrade        bool                  `json:"auto_upgrade_available"`
		Artifacts          []agentUpdateArtifact `json:"artifacts"`
		SignedManifest     string                `json:"signed_manifest"`
		ManifestSignature  string                `json:"manifest_signature"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.AutoUpgrade || len(resp.Artifacts) != 2 {
		t.Fatalf("expected auto-upgrade with 2 artifacts, got %+v", resp)
	}
	if resp.Artifacts[0].OS != "linux" || resp.Artifacts[1].OS != "windows" {
		t.Fatalf("artifacts not sorted/named as expected: %+v", resp.Artifacts)
	}
	linuxSum := sha256.Sum256(linuxContent)
	winSum := sha256.Sum256(windowsContent)
	if resp.Artifacts[0].SHA256 != hex.EncodeToString(linuxSum[:]) || resp.Artifacts[0].Size != int64(len(linuxContent)) || resp.Artifacts[0].URL != "/api/agent/upgrade/artifact/linux/amd64" {
		t.Fatalf("linux artifact = %+v", resp.Artifacts[0])
	}
	if resp.Artifacts[1].SHA256 != hex.EncodeToString(winSum[:]) || resp.Artifacts[1].URL != "/api/agent/upgrade/artifact/windows/amd64" {
		t.Fatalf("windows artifact = %+v", resp.Artifacts[1])
	}
	if signManifestTest(key, resp.SignedManifest) != resp.ManifestSignature {
		t.Fatal("manifest signature does not verify under command signing key")
	}
	var manifest struct {
		RecommendedVersion string                `json:"recommended_version"`
		Artifacts          []agentUpdateArtifact `json:"artifacts"`
	}
	if err := json.Unmarshal([]byte(resp.SignedManifest), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.RecommendedVersion != "0.15.0" || len(manifest.Artifacts) != 2 {
		t.Fatalf("signed manifest = %+v", manifest)
	}
	if signManifestTest([]byte("wrong-key-wrong-key-wrong-key-32"), resp.SignedManifest) == resp.ManifestSignature {
		t.Fatal("wrong key verified")
	}

	// Artifact download returns exact bytes + checksum header.
	rec = httptest.NewRecorder()
	api.agentUpgradeArtifact(rec, httptest.NewRequest(http.MethodGet, "/api/agent/upgrade/artifact/linux/amd64", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("artifact download: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != string(linuxContent) {
		t.Fatalf("artifact body = %q", rec.Body.String())
	}
	if rec.Header().Get("X-Checksum-SHA256") != hex.EncodeToString(linuxSum[:]) {
		t.Fatalf("checksum header = %q", rec.Header().Get("X-Checksum-SHA256"))
	}
	if rec.Header().Get("Content-Disposition") == "" || rec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("missing download headers: %v", rec.Header())
	}

	// Unknown platform, bad path, and unconfigured dir fail cleanly.
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/agent/upgrade/artifact/linux/arm64", http.StatusNotFound},
		{"/api/agent/upgrade/artifact/freebsd/amd64", http.StatusNotFound},
		{"/api/agent/upgrade/artifact/linux", http.StatusBadRequest},
		{"/api/agent/upgrade/artifact/linux/amd64/extra", http.StatusBadRequest},
	} {
		rec = httptest.NewRecorder()
		api.agentUpgradeArtifact(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != tc.want {
			t.Fatalf("%s: got %d, want %d", tc.path, rec.Code, tc.want)
		}
	}
	noDir := &API{store: &handlerMockStore{}}
	rec = httptest.NewRecorder()
	noDir.agentUpgradeArtifact(rec, httptest.NewRequest(http.MethodGet, "/api/agent/upgrade/artifact/linux/amd64", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unconfigured artifact: got %d, want 404", rec.Code)
	}

	// Without a configured directory the advisory stays compatible and disabled.
	plain := &API{store: &handlerMockStore{}, cfg: config.Config{CommandSigningKey: key}}
	rec = httptest.NewRecorder()
	plain.agentUpgradeInfo(rec, httptest.NewRequest(http.MethodGet, "/api/agent/upgrade", nil))
	if rec.Code != http.StatusOK || !contains(rec.Body.String(), `"auto_upgrade_available":false`) {
		t.Fatalf("plain upgrade info: %d %s", rec.Code, rec.Body.String())
	}

	// The agent-version query path must not overwrite the signed recommended
	// version with the server version.
	rec = httptest.NewRecorder()
	api.agentUpgradeInfo(rec, httptest.NewRequest(http.MethodGet, "/api/agent/upgrade?agent_version=0.14.0&agent_protocol=1", nil))
	var queried map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &queried); err != nil {
		t.Fatal(err)
	}
	if queried["recommended_version"] != "0.15.0" {
		t.Fatalf("recommended_version overridden by query path: %v", queried["recommended_version"])
	}
}

func TestAgentUpgradeManifestAllowsAgentAuthWithHostUUID(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	api := &API{store: &handlerMockStore{}, cfg: config.Config{CommandSigningKey: key}}
	hit := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		api.agentUpgradeInfo(w, r)
	})
	h := AuthMiddleware(key, key, false, nil, nil)(inner)
	hostUUID := "host-1"
	token := sharedAgentTokenForTest(key, hostUUID)

	// Agent auth + host_uuid is accepted for the signed manifest.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/agent/upgrade?host_uuid="+hostUUID, nil)
	req.Header.Set("X-Janus-Agent-Token", token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !hit {
		t.Fatalf("agent-auth upgrade manifest: got %d hit=%v (%s)", rec.Code, hit, rec.Body.String())
	}
	// An unauthenticated caller is still rejected unless it has a JWT; an
	// agent token with a bad signature must fail.
	hit = false
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/agent/upgrade?host_uuid="+hostUUID, nil)
	req.Header.Set("X-Janus-Agent-Token", "deadbeef")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || hit {
		t.Fatalf("bad agent token on manifest: got %d hit=%v", rec.Code, hit)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestAgentUpgradeArtifactRouteRequiresAgentAuth(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	api := &API{store: &handlerMockStore{}, cfg: config.Config{CommandSigningKey: key}}
	hit := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true; w.WriteHeader(http.StatusOK) })
	h := AuthMiddleware(key, key, false, nil, nil)(inner)
	hostUUID := "host-1"
	token := sharedAgentTokenForTest(key, hostUUID)

	// Correct host-bound agent token reaches the handler (then 404 from empty dir).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/agent/upgrade/artifact/linux/amd64?host_uuid="+hostUUID, nil)
	req.Header.Set("X-Janus-Agent-Token", token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !hit {
		t.Fatalf("valid agent auth: got %d hit=%v", rec.Code, hit)
	}
	// Missing host_uuid is rejected before handler.
	hit = false
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/agent/upgrade/artifact/linux/amd64", nil)
	req.Header.Set("X-Janus-Agent-Token", token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || hit {
		t.Fatalf("missing host_uuid: got %d hit=%v", rec.Code, hit)
	}
	// Bad token rejected with 401.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/agent/upgrade/artifact/linux/amd64?host_uuid="+hostUUID, nil)
	req.Header.Set("X-Janus-Agent-Token", "deadbeef")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || hit {
		t.Fatalf("bad agent token: got %d hit=%v", rec.Code, hit)
	}
	_ = api
}

func sharedAgentTokenForTest(key []byte, hostUUID string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(hostUUID))
	return hex.EncodeToString(mac.Sum(nil))
}
