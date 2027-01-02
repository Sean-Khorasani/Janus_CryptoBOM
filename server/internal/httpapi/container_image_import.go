package httpapi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	containerImageImportMaxBytes    = 64 << 20
	containerImageMaxArchiveEntries = 10000
	containerImageMaxLayerEntries   = 20000
	containerImageMaxArchiveBytes   = 192 << 20
	containerImageMaxDecompressed   = 256 << 20
	containerImageMaxLayerBytes     = 64 << 20
	containerImageMaxCandidateBytes = 8 << 20
	containerImageMaxLayers         = 128
	containerImageMaxImages         = 32
	containerImageMaxTrackedFiles   = 4000
	containerImageMaxPackages       = 200
	containerImageMaxIssues         = 1000
	containerImageTLSMigration      = "enable-tls13-hybrid"
	containerImageSecretMigration   = "container-image-secret-removal"
)

var (
	errContainerImageLimits = errors.New("container image archive exceeds scan limits")

	containerImageImageRefRE = regexp.MustCompile(`^[A-Za-z0-9._:@/+ -]{1,160}$`)
	containerImageDigestRE   = regexp.MustCompile(`^[a-z0-9]+:[a-fA-F0-9]{16,128}$`)
	containerImageKeyNameRE  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,164}$`)
	containerImageDigestPart = regexp.MustCompile(`^[a-fA-F0-9]+$`)
)

func importContainerImageSourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-container-image:" + source))
	return "img-" + hex.EncodeToString(sum[:6])
}

type containerImageIssue struct {
	Rule             string
	Severity         int32
	Title            string
	Description      string
	AssetRef         string
	Algorithm        string
	MigrationProfile string
}

type containerImageResult struct {
	Images            int
	Layers            int
	Packages          int
	Components        []*pb.CbomComponent
	Issues            []containerImageIssue
	WeakSettings      int
	PackagesTruncated bool
	FindingsTruncated bool
}

func containerImageIssueID(hostUUID string, issue containerImageIssue) string {
	sum := sha256.Sum256([]byte(hostUUID + "|" + issue.Rule + "|" + issue.AssetRef + "|" + issue.Algorithm))
	return "img-" + hex.EncodeToString(sum[:8])
}

func (r *containerImageResult) addIssue(issue containerImageIssue) {
	if len(r.Issues) >= containerImageMaxIssues {
		r.FindingsTruncated = true
		return
	}
	r.WeakSettings++
	r.Issues = append(r.Issues, issue)
}

func containerImageNormalizePath(raw string) string {
	cleaned := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	if cleaned == "" || cleaned == "." || cleaned == "/" {
		return ""
	}
	for _, r := range cleaned {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	cleaned = path.Clean("/" + cleaned)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" || cleaned == "." {
		return ""
	}
	return cleaned
}

type containerImageLimitReader struct {
	reader io.Reader
	left   int64
}

func (l *containerImageLimitReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, fmt.Errorf("%w: decompressed stream exceeds %d bytes", errContainerImageLimits, containerImageMaxDecompressed)
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.reader.Read(p)
	l.left -= int64(n)
	if l.left <= 0 && err == nil {
		return n, nil
	}
	return n, err
}

func containerImageIsGzip(data []byte) bool {
	return len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

func readContainerImageTar(data []byte) (map[string][]byte, error) {
	reader := io.Reader(bytes.NewReader(data))
	if containerImageIsGzip(data) {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("invalid gzip container image archive: %w", err)
		}
		defer gz.Close()
		reader = &containerImageLimitReader{reader: gz, left: containerImageMaxDecompressed}
	}
	tr := tar.NewReader(reader)
	files := map[string][]byte{}
	entries := 0
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid container image archive: %w", err)
		}
		entries++
		if entries > containerImageMaxArchiveEntries {
			return nil, fmt.Errorf("%w: too many archive entries (max %d)", errContainerImageLimits, containerImageMaxArchiveEntries)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		name := containerImageNormalizePath(hdr.Name)
		if name == "" {
			continue
		}
		if hdr.Size < 0 || hdr.Size > containerImageMaxLayerBytes {
			return nil, fmt.Errorf("%w: archive entry %s exceeds %d bytes", errContainerImageLimits, name, containerImageMaxLayerBytes)
		}
		total += hdr.Size
		if total > containerImageMaxArchiveBytes {
			return nil, fmt.Errorf("%w: archive contains more than %d bytes", errContainerImageLimits, containerImageMaxArchiveBytes)
		}
		content := make([]byte, hdr.Size)
		if _, err := io.ReadFull(tr, content); err != nil {
			return nil, fmt.Errorf("invalid container image archive entry %s: %w", name, err)
		}
		files[name] = content
	}
	return files, nil
}

type containerImageConfig struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Config       struct {
		Env        []string          `json:"Env"`
		Cmd        []string          `json:"Cmd"`
		Entrypoint []string          `json:"Entrypoint"`
		Labels     map[string]string `json:"Labels"`
	} `json:"config"`
}

type containerImageSpec struct {
	Ref          string
	Architecture string
	OS           string
	Env          []string
	Cmd          []string
	Entrypoint   []string
	Labels       map[string]string
	LayerBlobs   [][]byte
}

type dockerArchiveManifestEntry struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

type ociIndexDocument struct {
	Manifests []struct {
		Digest      string            `json:"digest"`
		Annotations map[string]string `json:"annotations"`
	} `json:"manifests"`
}

type ociManifestDocument struct {
	Config struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Layers []struct {
		Digest string `json:"digest"`
	} `json:"layers"`
}

func containerImageRef(tags []string, fallback string, index int) string {
	for _, tag := range tags {
		value := strings.TrimSpace(tag)
		if value == "" {
			continue
		}
		if containerImageImageRefRE.MatchString(value) && !strings.ContainsAny(value, "\r\n\t") {
			return value
		}
	}
	value := strings.TrimSpace(fallback)
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			value = ""
			break
		}
	}
	if value == "" {
		value = fmt.Sprintf("image-%d", index+1)
	}
	if len(value) > 160 {
		value = value[:160]
	}
	return value
}

func containerImageDigestPath(digest string) (string, error) {
	value := strings.TrimSpace(digest)
	if !containerImageDigestRE.MatchString(value) {
		return "", fmt.Errorf("invalid OCI digest %q", digest)
	}
	parts := strings.SplitN(value, ":", 2)
	if len(parts) != 2 || !containerImageDigestPart.MatchString(parts[1]) {
		return "", fmt.Errorf("invalid OCI digest %q", digest)
	}
	return "blobs/" + parts[0] + "/" + strings.ToLower(parts[1]), nil
}

func parseContainerImageArchive(files map[string][]byte) (string, []containerImageSpec, error) {
	_, hasDockerManifest := files["manifest.json"]
	_, hasOCIIndex := files["index.json"]
	_, hasOCILayout := files["oci-layout"]
	switch {
	case hasOCIIndex && (hasOCILayout || !hasDockerManifest):
		specs, err := parseOCILayoutImages(files)
		return "oci-layout", specs, err
	case hasDockerManifest:
		specs, err := parseDockerArchiveImages(files)
		return "docker-archive", specs, err
	default:
		return "", nil, errors.New("container image archive must contain manifest.json (Docker save) or index.json (OCI layout)")
	}
}

func parseContainerImageConfig(raw []byte, imageRef string) (containerImageConfig, error) {
	var doc containerImageConfig
	if err := json.Unmarshal(raw, &doc); err != nil {
		return doc, fmt.Errorf("invalid container image config for %s", imageRef)
	}
	return doc, nil
}

func parseDockerArchiveImages(files map[string][]byte) ([]containerImageSpec, error) {
	raw, ok := files["manifest.json"]
	if !ok {
		return nil, errors.New("Docker manifest.json is missing")
	}
	var entries []dockerArchiveManifestEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, errors.New("invalid Docker manifest.json")
	}
	if len(entries) == 0 {
		return nil, errors.New("Docker manifest.json contains no images")
	}
	if len(entries) > containerImageMaxImages {
		return nil, fmt.Errorf("%w: too many images (max %d)", errContainerImageLimits, containerImageMaxImages)
	}
	images := make([]containerImageSpec, 0, len(entries))
	seenRefs := map[string]int{}
	layerCount := 0
	for index, entry := range entries {
		configPath := containerImageNormalizePath(entry.Config)
		if configPath == "" {
			return nil, fmt.Errorf("Docker image %d is missing config path", index+1)
		}
		configRaw, ok := files[configPath]
		if !ok {
			return nil, fmt.Errorf("container image config %s is missing from archive", configPath)
		}
		fallback := strings.TrimSuffix(path.Base(configPath), ".json")
		ref := containerImageRef(entry.RepoTags, fallback, index)
		if count := seenRefs[ref]; count > 0 {
			seenRefs[ref] = count + 1
			ref = fmt.Sprintf("%s#%d", ref, count+1)
		} else {
			seenRefs[ref] = 1
		}
		config, err := parseContainerImageConfig(configRaw, ref)
		if err != nil {
			return nil, err
		}
		if len(entry.Layers) == 0 {
			return nil, fmt.Errorf("container image %s has no layers", ref)
		}
		spec := containerImageSpec{
			Ref: ref, Architecture: config.Architecture, OS: config.OS,
			Env: config.Config.Env, Cmd: config.Config.Cmd,
			Entrypoint: config.Config.Entrypoint, Labels: config.Config.Labels,
		}
		for _, layerPathRaw := range entry.Layers {
			layerPath := containerImageNormalizePath(layerPathRaw)
			blob, ok := files[layerPath]
			if !ok || layerPath == "" {
				return nil, fmt.Errorf("container image layer %s is missing from archive", layerPathRaw)
			}
			layerCount++
			if layerCount > containerImageMaxLayers {
				return nil, fmt.Errorf("%w: too many layers (max %d)", errContainerImageLimits, containerImageMaxLayers)
			}
			spec.LayerBlobs = append(spec.LayerBlobs, blob)
		}
		images = append(images, spec)
	}
	return images, nil
}

func parseOCILayoutImages(files map[string][]byte) ([]containerImageSpec, error) {
	raw, ok := files["index.json"]
	if !ok {
		return nil, errors.New("OCI index.json is missing")
	}
	var index ociIndexDocument
	if err := json.Unmarshal(raw, &index); err != nil {
		return nil, errors.New("invalid OCI index.json")
	}
	if len(index.Manifests) == 0 {
		return nil, errors.New("OCI index.json contains no manifests")
	}
	if len(index.Manifests) > containerImageMaxImages {
		return nil, fmt.Errorf("%w: too many images (max %d)", errContainerImageLimits, containerImageMaxImages)
	}
	images := make([]containerImageSpec, 0, len(index.Manifests))
	seenRefs := map[string]int{}
	layerCount := 0
	for i, descriptor := range index.Manifests {
		manifestPath, err := containerImageDigestPath(descriptor.Digest)
		if err != nil {
			return nil, err
		}
		manifestRaw, ok := files[manifestPath]
		if !ok {
			return nil, fmt.Errorf("OCI manifest blob %s is missing from archive", descriptor.Digest)
		}
		var manifest ociManifestDocument
		if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
			return nil, fmt.Errorf("invalid OCI manifest %s", descriptor.Digest)
		}
		if manifest.Config.Digest == "" {
			return nil, fmt.Errorf("OCI manifest %s is missing config digest", descriptor.Digest)
		}
		configPath, err := containerImageDigestPath(manifest.Config.Digest)
		if err != nil {
			return nil, err
		}
		configRaw, ok := files[configPath]
		if !ok {
			return nil, fmt.Errorf("OCI config blob %s is missing from archive", manifest.Config.Digest)
		}
		ref := containerImageRef(nil, descriptor.Annotations["org.opencontainers.image.ref.name"], i)
		if ref == fmt.Sprintf("image-%d", i+1) && descriptor.Annotations["org.opencontainers.image.ref.name"] == "" {
			ref = containerImageRef(nil, descriptor.Digest, i)
		}
		if count := seenRefs[ref]; count > 0 {
			seenRefs[ref] = count + 1
			ref = fmt.Sprintf("%s#%d", ref, count+1)
		} else {
			seenRefs[ref] = 1
		}
		config, err := parseContainerImageConfig(configRaw, ref)
		if err != nil {
			return nil, err
		}
		if len(manifest.Layers) == 0 {
			return nil, fmt.Errorf("OCI image %s has no layers", ref)
		}
		spec := containerImageSpec{
			Ref: ref, Architecture: config.Architecture, OS: config.OS,
			Env: config.Config.Env, Cmd: config.Config.Cmd,
			Entrypoint: config.Config.Entrypoint, Labels: config.Config.Labels,
		}
		for _, layer := range manifest.Layers {
			layerPath, err := containerImageDigestPath(layer.Digest)
			if err != nil {
				return nil, err
			}
			blob, ok := files[layerPath]
			if !ok {
				return nil, fmt.Errorf("OCI layer blob %s is missing from archive", layer.Digest)
			}
			layerCount++
			if layerCount > containerImageMaxLayers {
				return nil, fmt.Errorf("%w: too many layers (max %d)", errContainerImageLimits, containerImageMaxLayers)
			}
			spec.LayerBlobs = append(spec.LayerBlobs, blob)
		}
		images = append(images, spec)
	}
	return images, nil
}

func isContainerImageConfigPath(rawPath string) bool {
	lower := strings.ToLower(rawPath)
	base := path.Base(lower)
	if lower == "var/lib/dpkg/status" || lower == "lib/apk/db/installed" {
		return false
	}
	switch base {
	case "openssl.cnf", "openssl.conf", "nginx.conf", "apache2.conf", "httpd.conf",
		"sshd_config", "ssh_config", "java.security", "environment":
		return true
	}
	if strings.HasPrefix(lower, "etc/nginx/") && (strings.HasSuffix(base, ".conf") || strings.HasSuffix(base, ".cnf")) {
		return true
	}
	if (strings.HasPrefix(lower, "etc/apache2/") || strings.HasPrefix(lower, "etc/httpd/")) &&
		(strings.HasSuffix(base, ".conf") || strings.HasSuffix(base, ".cnf")) {
		return true
	}
	if strings.HasPrefix(lower, "etc/ssh/") && strings.HasSuffix(base, ".conf") {
		return true
	}
	if strings.HasPrefix(lower, "etc/ssl/") || strings.HasPrefix(lower, "etc/pki/") {
		if strings.HasSuffix(base, ".cnf") || strings.HasSuffix(base, ".conf") {
			return true
		}
	}
	if strings.HasPrefix(lower, "etc/crypto-policies/") && base == "config" {
		return true
	}
	return false
}

func isContainerImagePackagePath(rawPath string) bool {
	lower := strings.ToLower(rawPath)
	return lower == "var/lib/dpkg/status" || lower == "lib/apk/db/installed"
}

func isContainerImageKeyCandidatePath(rawPath string) bool {
	lower := strings.ToLower(rawPath)
	base := path.Base(lower)
	if strings.HasSuffix(base, ".pub") {
		return false
	}
	switch base {
	case "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc":
		return base != ".netrc"
	}
	for _, suffix := range []string{".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".p8"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

func containerImagePrivateKeyContent(rawPath string, content []byte) bool {
	lower := strings.ToLower(rawPath)
	base := path.Base(lower)
	switch base {
	case "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519":
		return true
	}
	for _, suffix := range []string{".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".p8"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return bytes.Contains(content, []byte("PRIVATE KEY-----"))
}

func removeContainerImageOverlayPath(overlay map[string][]byte, target string) {
	delete(overlay, target)
	prefix := target + "/"
	for key := range overlay {
		if strings.HasPrefix(key, prefix) {
			delete(overlay, key)
		}
	}
}

func applyContainerImageWhiteout(overlay map[string][]byte, whiteoutPath string) {
	base := path.Base(whiteoutPath)
	if !strings.HasPrefix(base, ".wh.") {
		return
	}
	dir := path.Dir(whiteoutPath)
	if dir == "." {
		dir = ""
	}
	if base == ".wh..wh..opq" {
		prefix := dir + "/"
		if dir == "" {
			prefix = ""
		}
		for key := range overlay {
			if strings.HasPrefix(key, prefix) {
				delete(overlay, key)
			}
		}
		return
	}
	name := strings.TrimPrefix(base, ".wh.")
	target := name
	if dir != "" {
		target = dir + "/" + name
	}
	removeContainerImageOverlayPath(overlay, target)
}

func containerImageConfigKeyValue(line string) (string, string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", "", false
	}
	idx := strings.IndexAny(trimmed, "=: \t")
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(trimmed[:idx])
	if !containerImageKeyNameRE.MatchString(key) {
		return "", "", false
	}
	rest := trimmed[idx:]
	rest = strings.TrimSpace(strings.TrimLeft(rest, "=: \t"))
	if hash := strings.Index(rest, "#"); hash >= 0 {
		rest = strings.TrimSpace(rest[:hash])
	}
	rest = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), ";"))
	rest = strings.Trim(rest, `"'`)
	if rest == "" {
		return "", "", false
	}
	return key, rest, true
}

func containerImageWeakCipherTokens(value string) []string {
	tokens := strings.FieldsFunc(value, func(r rune) bool {
		return r == ':' || r == ',' || r == ' ' || r == '\t' || r == ';'
	})
	kept := make([]string, 0, len(tokens))
	for _, token := range tokens {
		token = strings.Trim(strings.TrimSpace(token), `"'`)
		if token == "" || strings.HasPrefix(token, "!") || strings.HasPrefix(token, "-") {
			continue
		}
		kept = append(kept, token)
	}
	return cfnWeakCiphers(strings.Join(kept, " "))
}

func containerImageLineFindings(result *containerImageResult, imageRef, assetRef, line string, cryptoPolicyConfig bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return
	}
	add := func(rule string, severity int32, title, description, algorithm, profile string) {
		result.addIssue(containerImageIssue{
			Rule: rule, Severity: severity, Title: title, Description: description,
			AssetRef: assetRef, Algorithm: algorithm, MigrationProfile: profile,
		})
	}
	if cryptoPolicyConfig && strings.Contains(strings.ToUpper(trimmed), "LEGACY") {
		add("IMAGE-CRYPTO-POLICY-LEGACY", 4, "Container image enables legacy system crypto policy",
			fmt.Sprintf("Image %s configures %s with LEGACY system crypto policy. Use DEFAULT/FUTURE or an explicitly approved policy.", imageRef, assetRef),
			"LEGACY-SYSTEM-CRYPTO-POLICY", containerImageTLSMigration)
	}
	if ciLineVerifyDisabled(trimmed) {
		add("IMAGE-TLS-VERIFY-DISABLED", 4, "Container image disables TLS certificate verification",
			fmt.Sprintf("Image %s disables TLS certificate verification in %s. Remove the insecure override and trust an approved CA bundle.", imageRef, assetRef),
			"TLS-VERIFY-DISABLED", containerImageTLSMigration)
	}
	if ciLineLegacyPolicy(trimmed) {
		add("IMAGE-CRYPTO-POLICY-LEGACY", 4, "Container image enables legacy system crypto policy",
			fmt.Sprintf("Image %s runs update-crypto-policies --set LEGACY in %s. Use DEFAULT/FUTURE or an explicitly approved policy.", imageRef, assetRef),
			"LEGACY-SYSTEM-CRYPTO-POLICY", containerImageTLSMigration)
	}
	if ciInlineWeakFlag10RE.MatchString(trimmed) {
		add("IMAGE-TLS-WEAK-PROTOCOL", 4, "Container image configures a weak TLS protocol",
			fmt.Sprintf("Image %s configures TLSv1.0 in %s. Enforce TLS 1.3 with hybrid PQC key exchange.", imageRef, assetRef),
			"TLSv1.0", containerImageTLSMigration)
	}
	if ciInlineWeakFlag11RE.MatchString(trimmed) {
		add("IMAGE-TLS-WEAK-PROTOCOL", 4, "Container image configures a weak TLS protocol",
			fmt.Sprintf("Image %s configures TLSv1.1 in %s. Enforce TLS 1.3 with hybrid PQC key exchange.", imageRef, assetRef),
			"TLSv1.1", containerImageTLSMigration)
	}
	key, value, ok := containerImageConfigKeyValue(trimmed)
	if !ok {
		return
	}
	lowerKey := strings.ToLower(key)
	if cfnSensitiveKey(key) {
		return
	}
	if strings.Contains(lowerKey, "ssl") || strings.Contains(lowerKey, "tls") || strings.Contains(lowerKey, "protocol") {
		for _, token := range cfnWeakProtocols(key, value) {
			add("IMAGE-TLS-WEAK-PROTOCOL", 4, "Container image configures a weak TLS protocol",
				fmt.Sprintf("Image %s configures %s allowing %s. Enforce TLS 1.3 with hybrid PQC key exchange.", imageRef, assetRef, token),
				token, containerImageTLSMigration)
		}
	}
	if strings.Contains(lowerKey, "cipher") {
		for _, token := range containerImageWeakCipherTokens(value) {
			add("IMAGE-TLS-WEAK-CIPHER", 4, "Container image configures a weak TLS cipher",
				fmt.Sprintf("Image %s configures %s allowing %s. Remove legacy/export/null ciphers and use TLS 1.3 AEAD suites.", imageRef, assetRef, token),
				token, containerImageTLSMigration)
		}
	}
}

func scanContainerImageConfigFile(result *containerImageResult, imageRef, filePath string, content []byte) {
	sourcePath := "image:" + imageRef + "#" + filePath
	cryptoPolicyConfig := strings.EqualFold(filePath, "etc/crypto-policies/config")
	lines := strings.Split(string(content), "\n")
	for index, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		containerImageLineFindings(result, imageRef, fmt.Sprintf("%s:%d", sourcePath, index+1), line, cryptoPolicyConfig)
	}
}

func scanContainerImageMetadata(result *containerImageResult, spec containerImageSpec) {
	env := append([]string(nil), spec.Env...)
	sort.Strings(env)
	for _, item := range env {
		key := item
		if equals := strings.Index(item, "="); equals >= 0 {
			key = strings.TrimSpace(item[:equals])
		} else if colon := strings.Index(item, ":"); colon >= 0 {
			key = strings.TrimSpace(item[:colon])
		}
		if key == "" || cfnSensitiveKey(key) {
			continue
		}
		containerImageLineFindings(result, spec.Ref, fmt.Sprintf("image:%s#config.env:%s", spec.Ref, cfnClip(key, 80)), item, false)
	}
	if len(spec.Cmd) > 0 {
		containerImageLineFindings(result, spec.Ref, fmt.Sprintf("image:%s#config.cmd", spec.Ref), strings.Join(spec.Cmd, " "), false)
	}
	if len(spec.Entrypoint) > 0 {
		containerImageLineFindings(result, spec.Ref, fmt.Sprintf("image:%s#config.entrypoint", spec.Ref), strings.Join(spec.Entrypoint, " "), false)
	}
	labelKeys := make([]string, 0, len(spec.Labels))
	for key := range spec.Labels {
		labelKeys = append(labelKeys, key)
	}
	sort.Strings(labelKeys)
	for _, key := range labelKeys {
		lower := strings.ToLower(key)
		if cfnSensitiveKey(key) {
			continue
		}
		if strings.Contains(lower, "tls") || strings.Contains(lower, "ssl") || strings.Contains(lower, "crypto") || strings.Contains(lower, "protocol") || strings.Contains(lower, "cipher") {
			line := key + "=" + spec.Labels[key]
			containerImageLineFindings(result, spec.Ref, fmt.Sprintf("image:%s#config.label:%s", spec.Ref, cfnClip(key, 80)), line, false)
		}
	}
}

func parseContainerImagePackages(filePath string, content []byte) []containerPackage {
	text := string(content)
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := []containerPackage{}
	name, version := "", ""
	flush := func() {
		if name != "" && isCryptoRelevantPackage(name) {
			out = append(out, containerPackage{Name: name, Version: version, Ecosystem: packageEcosystem(filePath)})
		}
		name, version = "", ""
	}
	if isContainerImagePackagePath(filePath) && strings.HasSuffix(strings.ToLower(filePath), "installed") {
		for _, line := range lines {
			if strings.TrimSpace(line) == "" {
				flush()
				continue
			}
			switch {
			case strings.HasPrefix(line, "P:"):
				name = strings.TrimSpace(strings.TrimPrefix(line, "P:"))
			case strings.HasPrefix(line, "V:"):
				version = strings.TrimSpace(strings.TrimPrefix(line, "V:"))
			}
		}
		flush()
		return out
	}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		if colon := strings.Index(line, ":"); colon > 0 {
			field := strings.TrimSpace(line[:colon])
			value := strings.TrimSpace(line[colon+1:])
			switch field {
			case "Package":
				name = value
			case "Version":
				version = value
			}
		}
	}
	flush()
	return out
}

type containerPackage struct {
	Ecosystem string
	Name      string
	Version   string
}

func packageEcosystem(filePath string) string {
	if strings.HasSuffix(strings.ToLower(filePath), "installed") {
		return "apk"
	}
	return "dpkg"
}

func isCryptoRelevantPackage(name string) bool {
	lower := strings.ToLower(name)
	for _, token := range []string{
		"ssl", "crypto", "openssh", "ssh", "dropbear", "gnutls", "mbedtls", "wolfssl",
		"nss", "gnupg", "gpg", "gcrypt", "sodium", "kerberos", "krb5", "openjdk",
		"java", "jdk", "jre", "nginx", "apache", "httpd", "curl", "openssl", "libressl",
		"boringssl", "keyutils", "p11", "pkcs", "tpm", "cert",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func processContainerImageLayer(result *containerImageResult, imageRef string, layerIndex int, blob []byte, overlay map[string][]byte) error {
	reader := io.Reader(bytes.NewReader(blob))
	if containerImageIsGzip(blob) {
		gz, err := gzip.NewReader(bytes.NewReader(blob))
		if err != nil {
			return fmt.Errorf("invalid gzip layer %d for image %s", layerIndex, imageRef)
		}
		defer gz.Close()
		reader = &containerImageLimitReader{reader: gz, left: containerImageMaxDecompressed}
	}
	tr := tar.NewReader(reader)
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, errContainerImageLimits) || strings.Contains(err.Error(), "container image archive exceeds scan limits") {
				return err
			}
			return fmt.Errorf("invalid tar layer %d for image %s: %w", layerIndex, imageRef, err)
		}
		entries++
		if entries > containerImageMaxLayerEntries {
			return fmt.Errorf("%w: layer %d has too many entries (max %d)", errContainerImageLimits, layerIndex, containerImageMaxLayerEntries)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		filePath := containerImageNormalizePath(hdr.Name)
		if filePath == "" {
			continue
		}
		base := path.Base(filePath)
		if strings.HasPrefix(base, ".wh.") {
			applyContainerImageWhiteout(overlay, filePath)
			continue
		}
		configCandidate := isContainerImageConfigPath(filePath) || isContainerImagePackagePath(filePath)
		keyCandidate := isContainerImageKeyCandidatePath(filePath)
		if !configCandidate && !keyCandidate {
			continue
		}
		if hdr.Size < 0 || hdr.Size > containerImageMaxCandidateBytes {
			continue
		}
		content := make([]byte, hdr.Size)
		if _, err := io.ReadFull(tr, content); err != nil {
			return fmt.Errorf("invalid tar entry %s in layer %d for image %s: %w", filePath, layerIndex, imageRef, err)
		}
		if keyCandidate && containerImagePrivateKeyContent(filePath, content) {
			result.addIssue(containerImageIssue{
				Rule: "IMAGE-PRIVATE-KEY-MATERIAL", Severity: 4,
				Title: "Container image layer contains private key material",
				Description: fmt.Sprintf(
					"Image %s contains private key material at %s in layer %d (content not included). Remove baked secrets, rotate affected keys and inject secrets at runtime.",
					imageRef, filePath, layerIndex),
				AssetRef:  fmt.Sprintf("image:%s#layer-%d:%s", imageRef, layerIndex, filePath),
				Algorithm: "private-key", MigrationProfile: containerImageSecretMigration,
			})
		}
		if configCandidate {
			if _, exists := overlay[filePath]; !exists && len(overlay) >= containerImageMaxTrackedFiles {
				return fmt.Errorf("%w: image %s tracks too many candidate files (max %d)", errContainerImageLimits, imageRef, containerImageMaxTrackedFiles)
			}
			overlay[filePath] = content
		}
	}
	return nil
}

func scanContainerImageSpec(result *containerImageResult, spec containerImageSpec) error {
	version := "unknown"
	if spec.OS != "" || spec.Architecture != "" {
		version = strings.Trim(strings.Join([]string{spec.OS, spec.Architecture}, "/"), "/")
	}
	if version == "" {
		version = "unknown"
	}
	ref := "container-image:" + spec.Ref
	result.Components = append(result.Components, &pb.CbomComponent{
		BomRef: ref, Name: spec.Ref, Version: version, ComponentType: "container-image",
		FilePath: "image:" + spec.Ref, Language: "container-image", Reachable: true,
	})
	result.Images++
	scanContainerImageMetadata(result, spec)

	overlay := map[string][]byte{}
	for index, blob := range spec.LayerBlobs {
		result.Layers++
		if err := processContainerImageLayer(result, spec.Ref, index+1, blob, overlay); err != nil {
			return err
		}
	}
	paths := make([]string, 0, len(overlay))
	for filePath := range overlay {
		paths = append(paths, filePath)
	}
	sort.Strings(paths)
	packageSet := map[string]containerPackage{}
	for _, filePath := range paths {
		content := overlay[filePath]
		if isContainerImageConfigPath(filePath) {
			scanContainerImageConfigFile(result, spec.Ref, filePath, content)
		}
		if isContainerImagePackagePath(filePath) {
			for _, pkg := range parseContainerImagePackages(filePath, content) {
				key := pkg.Ecosystem + ":" + pkg.Name + ":" + pkg.Version
				packageSet[key] = pkg
			}
		}
	}
	keys := make([]string, 0, len(packageSet))
	for key := range packageSet {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if result.Packages >= containerImageMaxPackages {
			result.PackagesTruncated = true
			break
		}
		pkg := packageSet[key]
		pkgRef := cfnClip("container-package:"+spec.Ref+":"+pkg.Ecosystem+":"+pkg.Name+":"+pkg.Version, 240)
		result.Components = append(result.Components, &pb.CbomComponent{
			BomRef: pkgRef, Name: pkg.Name, Version: pkg.Version, ComponentType: "container-package",
			FilePath: "image:" + spec.Ref, Language: "container-package", Reachable: true,
		})
		result.Packages++
	}
	return nil
}

func scanContainerImageArchive(files map[string][]byte) (string, containerImageResult, error) {
	format, specs, err := parseContainerImageArchive(files)
	if err != nil {
		return "", containerImageResult{}, err
	}
	result := containerImageResult{Components: []*pb.CbomComponent{}, Issues: []containerImageIssue{}}
	for _, spec := range specs {
		if err := scanContainerImageSpec(&result, spec); err != nil {
			return "", containerImageResult{}, err
		}
	}
	return format, result, nil
}

// importContainerImage handles POST /api/imports/container-image: parses a
// Docker save or OCI layout tar(.gz) archive, scans layer configs, metadata,
// private key material and crypto-relevant OS packages, and ingests synthetic
// components/findings for the caller tenant.
func (a *API) importContainerImage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	hostUUID := strings.TrimSpace(r.URL.Query().Get("host_uuid"))
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	if hostUUID != "" {
		clean, ok := sanitizeImportLabel(hostUUID)
		if !ok || len(clean) > 120 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid must be 1-120 printable characters without control characters"})
			return
		}
		hostUUID = clean
		if owner, err := a.store.AssetTenant(r.Context(), hostUUID); err == nil && owner != "" && owner != tenant {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
			return
		}
	} else if source != "" {
		cleanSource, ok := sanitizeImportLabel(source)
		if !ok || len(cleanSource) > cyclonedxImportSourceMax {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "source must be 1-128 printable characters without control characters"})
			return
		}
		source = cleanSource
		hostUUID = importContainerImageSourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "container-image-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "container-image-import"
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, containerImageImportMaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(raw) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "container image archive is empty"})
		return
	}
	files, err := readContainerImageTar(raw)
	if err != nil {
		if errors.Is(err, errContainerImageLimits) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	format, scan, err := scanContainerImageArchive(files)
	if err != nil {
		if errors.Is(err, errContainerImageLimits) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "container-image", OsVersion: "archive",
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "container-image-import",
		Capabilities: []string{"container-image-import"},
	}
	if err := a.store.UpsertAgent(r.Context(), reg, "", tenant); err != nil {
		writeError(w, err)
		return
	}
	payload := &pb.CbomTelemetryPayload{
		TelemetryId:      uuid.NewString(),
		HostUuid:         hostUUID,
		ScanStartedUnix:  now.Unix(),
		ScanFinishedUnix: now.Unix(),
		Components:       scan.Components,
	}
	sort.SliceStable(scan.Issues, func(i, j int) bool {
		if scan.Issues[i].Rule != scan.Issues[j].Rule {
			return scan.Issues[i].Rule < scan.Issues[j].Rule
		}
		if scan.Issues[i].AssetRef != scan.Issues[j].AssetRef {
			return scan.Issues[i].AssetRef < scan.Issues[j].AssetRef
		}
		return scan.Issues[i].Algorithm < scan.Issues[j].Algorithm
	})
	for _, issue := range scan.Issues {
		payload.Findings = append(payload.Findings, &pb.CryptoFinding{
			FindingId: containerImageIssueID(hostUUID, issue), Severity: issue.Severity,
			Title: issue.Title, Description: issue.Description,
			AssetRef: issue.AssetRef, Algorithm: issue.Algorithm,
			PolicyRuleId: issue.Rule, MigrationProfile: issue.MigrationProfile,
		})
	}
	if a.engine != nil {
		a.engine.AssessWithProfile(payload, a.activeProfileForTenant(r.Context()))
	}
	if err := a.store.InsertTelemetry(r.Context(), payload); err != nil {
		writeError(w, err)
		return
	}
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CONTAINER_IMAGE_IMPORT",
		Details: fmt.Sprintf(
			"tenant=%s host_uuid=%s source=%s format=%s images=%d layers=%d packages=%d components=%d weak_settings=%d findings=%d truncated=%t",
			tenant, hostUUID, source, format, scan.Images, scan.Layers, scan.Packages, len(scan.Components),
			scan.WeakSettings, len(payload.Findings), scan.FindingsTruncated || scan.PackagesTruncated),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":             "imported",
		"tenant_id":          tenant,
		"host_uuid":          hostUUID,
		"hostname":           hostname,
		"format":             "container-image",
		"archive_format":     format,
		"images":             scan.Images,
		"layers":             scan.Layers,
		"packages":           scan.Packages,
		"components":         len(scan.Components),
		"weak_settings":      scan.WeakSettings,
		"findings":           len(payload.Findings),
		"packages_truncated": scan.PackagesTruncated,
		"findings_truncated": scan.FindingsTruncated,
	})
}
