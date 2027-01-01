package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/janus-cbom/janus/server/internal/version"
)

// agentUpdateArtifact describes one downloadable agent binary in the signed
// update manifest. The manifest HMAC authenticates the hash/size/URL so an
// agent must verify both the manifest signature and the downloaded checksum.
type agentUpdateArtifact struct {
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	URL      string `json:"url"`
}

var agentUpdateFilePattern = regexp.MustCompile(`^janus-agent-(linux|windows)-(amd64|arm64)(\.exe)?$`)

// signedUpdateManifestWithArtifacts builds a canonical signed advisory. The
// artifacts slice is sorted and included only when non-empty; the signature is
// HMAC-SHA256 hex over the exact manifest JSON bytes (verified by agents with
// command_sig::verify_blob_hmac).
func signedUpdateManifestWithArtifacts(key []byte, nowUnix int64, recommendedVersion string, artifacts []agentUpdateArtifact) (string, string) {
	if recommendedVersion == "" {
		recommendedVersion = version.Version
	}
	sorted := append([]agentUpdateArtifact(nil), artifacts...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].OS != sorted[j].OS {
			return sorted[i].OS < sorted[j].OS
		}
		return sorted[i].Arch < sorted[j].Arch
	})
	manifestStruct := struct {
		ServerVersion        string                `json:"server_version"`
		AgentProtocolVersion string                `json:"agent_protocol_version"`
		RecommendedVersion   string                `json:"recommended_version"`
		SignedAtUnix         int64                 `json:"signed_at_unix"`
		Artifacts            []agentUpdateArtifact `json:"artifacts,omitempty"`
	}{
		ServerVersion:        version.Version,
		AgentProtocolVersion: version.AgentProtocolVersion,
		RecommendedVersion:   recommendedVersion,
		SignedAtUnix:         nowUnix,
		Artifacts:            sorted,
	}
	manifest, _ := json.Marshal(manifestStruct)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(manifest)
	return string(manifest), hex.EncodeToString(mac.Sum(nil))
}

// scanAgentUpdateArtifacts indexes configured agent binaries by OS/arch and
// computes their SHA-256 and size. Missing/unreadable directories yield an
// empty list (auto-update simply stays unavailable).
func scanAgentUpdateArtifacts(dir string) []agentUpdateArtifact {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []agentUpdateArtifact
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		m := agentUpdateFilePattern.FindStringSubmatch(entry.Name())
		if m == nil {
			continue
		}
		osName, arch := m[1], m[2]
		if osName == "windows" && m[3] == "" {
			continue
		}
		if osName == "linux" && m[3] != "" {
			continue
		}
		full := filepath.Join(dir, entry.Name())
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		f, err := os.Open(full)
		if err != nil {
			continue
		}
		h := sha256.New()
		size, err := io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			continue
		}
		out = append(out, agentUpdateArtifact{
			OS:       osName,
			Arch:     arch,
			Filename: entry.Name(),
			SHA256:   hex.EncodeToString(h.Sum(nil)),
			Size:     size,
			URL:      fmt.Sprintf("/api/agent/upgrade/artifact/%s/%s", osName, arch),
		})
	}
	return out
}

// findAgentUpdateArtifact returns the configured artifact metadata for os/arch.
func findAgentUpdateArtifact(dir, osName, arch string) (agentUpdateArtifact, bool) {
	for _, a := range scanAgentUpdateArtifacts(dir) {
		if a.OS == osName && a.Arch == arch {
			return a, true
		}
	}
	return agentUpdateArtifact{}, false
}

// agentUpgradeArtifact serves GET /api/agent/upgrade/artifact/{os}/{arch}
// from the operator-configured update directory. Agents authenticate with the
// usual host-bound/pre-agent request auth (host_uuid query + headers); the
// signed manifest carries the expected SHA-256 so agents verify the bytes.
func (a *API) agentUpgradeArtifact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/agent/upgrade/artifact/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "artifact path must be /api/agent/upgrade/artifact/{os}/{arch}"})
		return
	}
	osName, arch := parts[0], parts[1]
	if (osName != "linux" && osName != "windows") || (arch != "amd64" && arch != "arm64") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no artifact for this platform"})
		return
	}
	artifact, ok := findAgentUpdateArtifact(a.cfg.AgentUpdateDir, osName, arch)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent update artifact is not configured"})
		return
	}
	full := filepath.Join(a.cfg.AgentUpdateDir, artifact.Filename)
	f, err := os.Open(full)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "artifact file is unavailable"})
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", artifact.Filename))
	w.Header().Set("X-Checksum-SHA256", artifact.SHA256)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", artifact.Size))
	if _, err := io.Copy(w, f); err != nil {
		return
	}
}
