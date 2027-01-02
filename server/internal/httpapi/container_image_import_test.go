package httpapi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
)

func makeTestTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		content := files[name]
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("tar header %s: %v", name, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("tar write %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func gzipTestData(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func sha256TestHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func buildDockerImageArchive(t *testing.T) []byte {
	t.Helper()
	layer1 := makeTestTar(t, map[string][]byte{
		"etc/nginx/nginx.conf":          []byte("ssl_protocols TLSv1 TLSv1.1;\nssl_ciphers 3DES;\n"),
		"etc/nginx/conf.d/legacy.conf":  []byte("ssl_protocols TLSv1.2 TLSv1.1;\nssl_ciphers HIGH:!aNULL:!MD5:RC4-SHA;\n"),
		"etc/nginx/conf.d/removed.conf": []byte("ssl_protocols TLSv1.0;\n"),
		"etc/ssl/openssl.cnf":           []byte("[system_default_sect]\nMinProtocol = TLSv1.0\nCipherString = DEFAULT:@SECLEVEL=0:3DES\n"),
		"etc/crypto-policies/config":    []byte("LEGACY\n"),
		"etc/environment":               []byte("NODE_TLS_REJECT_UNAUTHORIZED=0\n"),
		"root/.ssh/id_rsa":              []byte("-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAAAA\n-----END " + "OPENSSH PRIVATE KEY-----\n"),
		"var/lib/dpkg/status":           []byte("Package: openssl\nStatus: install ok installed\nVersion: 1.1.1-1\n\nPackage: bash\nVersion: 5.0-1\n\nPackage: curl\nVersion: 1.1.1-1\n"),
	})
	layer2 := makeTestTar(t, map[string][]byte{
		"etc/nginx/nginx.conf":              []byte("ssl_protocols TLSv1.3;\nssl_ciphers TLS_AES_256_GCM_SHA384;\n"),
		"etc/nginx/conf.d/.wh.removed.conf": []byte{},
	})
	config := []byte(`{"architecture":"amd64","os":"linux","config":{"Env":["PATH=/usr/bin","NODE_TLS_REJECT_UNAUTHORIZED=0","TLS_MIN_VERSION=1.1","API_TOKEN=TLSv1.0 RC4-SENSITIVE-DO-NOT-INGEST"],"Cmd":["app","--tlsv1.0"],"Labels":{"tls.min_version":"1.0"}}}`)
	manifest := []byte(`[{"Config":"config.json","RepoTags":["demo-app:1.0"],"Layers":["layer1/layer.tar","layer2/layer.tar"]}]`)
	return makeTestTar(t, map[string][]byte{
		"manifest.json":    manifest,
		"config.json":      config,
		"layer1/layer.tar": layer1,
		"layer2/layer.tar": layer2,
	})
}

func buildOCIArchive(t *testing.T) []byte {
	t.Helper()
	layer := gzipTestData(t, makeTestTar(t, map[string][]byte{
		"lib/apk/db/installed":       []byte("P:openssl\nV:3.0.1-r0\n\nP:musl\nV:1.2.4-r0\n"),
		"etc/ssl/private/server.key": []byte("-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----\n"),
		"etc/nginx/nginx.conf":       []byte("ssl_protocols TLSv1.2 TLSv1.3;\n"),
	}))
	config := []byte(`{"architecture":"arm64","os":"linux","config":{"Env":["TLS_CIPHERS=RC4-SHA"],"Cmd":["/bin/sh","-c","update-crypto-policies --set LEGACY"]}}`)
	layerDigest := sha256TestHex(layer)
	configDigest := sha256TestHex(config)
	manifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:%s","size":%d}]}`,
		configDigest, len(config), layerDigest, len(layer)))
	manifestDigest := sha256TestHex(manifest)
	index := []byte(fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:%s","annotations":{"org.opencontainers.image.ref.name":"oci-demo:2.0"}}]}`, manifestDigest))
	outer := makeTestTar(t, map[string][]byte{
		"oci-layout":                     []byte(`{"imageLayoutVersion":"1.0.0"}`),
		"index.json":                     index,
		"blobs/sha256/" + manifestDigest: manifest,
		"blobs/sha256/" + configDigest:   config,
		"blobs/sha256/" + layerDigest:    layer,
	})
	return gzipTestData(t, outer)
}

func TestImportContainerImageDockerArchiveCreatesComponentsAndFindings(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importContainerImage))
	archive := buildDockerImageArchive(t)
	req := httptest.NewRequest(http.MethodPost, "/api/imports/container-image?source=image%3Aprod%2Fpayments", bytes.NewReader(archive))
	req = ciTestContext(req, "operator", "tenant-a")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("container image import = %d body=%s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured import: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := importContainerImageSourceHostUUID("image:prod/payments")
	if !strings.HasPrefix(wantHost, "img-") || len(wantHost) != len("img-")+12 || importContainerImageSourceHostUUID("image:prod/payments") != wantHost {
		t.Fatalf("source host uuid = %q", wantHost)
	}
	if st.agent.HostUuid != wantHost || st.agent.Hostname != "image:prod/payments" ||
		st.agent.AgentVersion != "container-image-import" || st.agent.OsName != "container-image" ||
		st.agent.OsVersion != "archive" || len(st.agent.Capabilities) != 1 || st.agent.Capabilities[0] != "container-image-import" {
		t.Fatalf("agent registration = %+v want host %s", st.agent, wantHost)
	}
	comps := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		comps[comp.BomRef] = comp
	}
	if len(comps) != 3 {
		t.Fatalf("components = %d, want 3: %+v", len(comps), comps)
	}
	imageComp := comps["container-image:demo-app:1.0"]
	if imageComp == nil || imageComp.Name != "demo-app:1.0" || imageComp.Version != "linux/amd64" ||
		imageComp.ComponentType != "container-image" || imageComp.Language != "container-image" ||
		imageComp.FilePath != "image:demo-app:1.0" || !imageComp.Reachable {
		t.Fatalf("image component = %+v", imageComp)
	}
	opensslPkg := comps["container-package:demo-app:1.0:dpkg:openssl:1.1.1-1"]
	curlPkg := comps["container-package:demo-app:1.0:dpkg:curl:1.1.1-1"]
	if opensslPkg == nil || opensslPkg.Name != "openssl" || opensslPkg.Version != "1.1.1-1" ||
		opensslPkg.ComponentType != "container-package" || opensslPkg.Language != "container-package" ||
		opensslPkg.FilePath != "image:demo-app:1.0" || !opensslPkg.Reachable {
		t.Fatalf("openssl package component = %+v", opensslPkg)
	}
	if curlPkg == nil || curlPkg.Name != "curl" || curlPkg.Version != "1.1.1-1" {
		t.Fatalf("curl package component = %+v", curlPkg)
	}
	if _, exists := comps["container-package:demo-app:1.0:dpkg:bash:5.0-1"]; exists {
		t.Fatal("non-crypto package bash should not be ingested")
	}
	manualRules := map[string]int{}
	for _, finding := range st.telemetry.Findings {
		switch finding.PolicyRuleId {
		case "IMAGE-TLS-WEAK-PROTOCOL", "IMAGE-TLS-WEAK-CIPHER", "IMAGE-TLS-VERIFY-DISABLED",
			"IMAGE-CRYPTO-POLICY-LEGACY", "IMAGE-PRIVATE-KEY-MATERIAL":
			manualRules[finding.PolicyRuleId]++
			if !strings.HasPrefix(finding.FindingId, "img-") || finding.AssetRef == "" ||
				finding.Description == "" || finding.Title == "" || finding.Severity != 4 {
				t.Fatalf("malformed container image finding: %+v", finding)
			}
			if finding.PolicyRuleId == "IMAGE-PRIVATE-KEY-MATERIAL" {
				if finding.MigrationProfile != "container-image-secret-removal" {
					t.Fatalf("secret finding profile = %+v", finding)
				}
			} else if finding.MigrationProfile != "enable-tls13-hybrid" {
				t.Fatalf("TLS finding profile = %+v", finding)
			}
		}
		if strings.Contains(finding.Description, "SENSITIVE-DO-NOT-INGEST") ||
			strings.Contains(finding.Description, "API_TOKEN") || strings.Contains(finding.AssetRef, "API_TOKEN") {
			t.Fatalf("finding leaked sensitive image env: %+v", finding)
		}
	}
	wantRules := map[string]int{
		"IMAGE-TLS-WEAK-PROTOCOL":    5,
		"IMAGE-TLS-WEAK-CIPHER":      3,
		"IMAGE-TLS-VERIFY-DISABLED":  2,
		"IMAGE-CRYPTO-POLICY-LEGACY": 1,
		"IMAGE-PRIVATE-KEY-MATERIAL": 1,
	}
	if !reflectRulesEqual(manualRules, wantRules) {
		t.Fatalf("manual rules = %v, want %v", manualRules, wantRules)
	}
	if len(st.telemetry.Findings) < 12 {
		t.Fatalf("findings = %d, want at least 12", len(st.telemetry.Findings))
	}
	// Layer overlay: overwritten weak nginx.conf and whiteouted removed.conf must not produce findings.
	for _, finding := range st.telemetry.Findings {
		if strings.Contains(finding.AssetRef, "etc/nginx/nginx.conf") || strings.Contains(finding.AssetRef, "removed.conf") {
			t.Fatalf("overlay/whiteout did not suppress finding: %+v", finding)
		}
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "imported" || resp["format"] != "container-image" ||
		resp["archive_format"] != "docker-archive" || resp["tenant_id"] != "tenant-a" ||
		resp["host_uuid"] != wantHost || resp["hostname"] != "image:prod/payments" ||
		resp["images"] != float64(1) || resp["layers"] != float64(2) || resp["packages"] != float64(2) ||
		resp["components"] != float64(3) || resp["weak_settings"] != float64(12) ||
		resp["findings"] != float64(len(st.telemetry.Findings)) ||
		resp["packages_truncated"] != false || resp["findings_truncated"] != false {
		t.Fatalf("container image response = %+v", resp)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "CONTAINER_IMAGE_IMPORT" ||
		!strings.Contains(st.audits[0].Details, "format=docker-archive") ||
		!strings.Contains(st.audits[0].Details, "images=1") ||
		!strings.Contains(st.audits[0].Details, "layers=2") ||
		!strings.Contains(st.audits[0].Details, "packages=2") ||
		!strings.Contains(st.audits[0].Details, "components=3") ||
		!strings.Contains(st.audits[0].Details, "weak_settings=12") ||
		!strings.Contains(st.audits[0].Details, "findings="+intStr(int64(len(st.telemetry.Findings)))) {
		t.Fatalf("audits = %+v", st.audits)
	}
}

func reflectRulesEqual(got, want map[string]int) bool {
	if len(got) != len(want) {
		return false
	}
	for key, value := range want {
		if got[key] != value {
			return false
		}
	}
	return true
}

func TestImportContainerImageOCIArchiveGzipLayer(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importContainerImage))
	req := httptest.NewRequest(http.MethodPost, "/api/imports/container-image?source=oci%3Aregistry%2Frepo", bytes.NewReader(buildOCIArchive(t)))
	req = ciTestContext(req, "operator", "tenant-a")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("OCI import = %d body=%s", w.Code, w.Body.String())
	}
	if len(st.telemetry.Components) != 2 {
		t.Fatalf("OCI components = %d: %+v", len(st.telemetry.Components), st.telemetry.Components)
	}
	comps := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		comps[comp.BomRef] = comp
	}
	if comps["container-image:oci-demo:2.0"] == nil || comps["container-image:oci-demo:2.0"].Version != "linux/arm64" {
		t.Fatalf("OCI image component = %+v", comps["container-image:oci-demo:2.0"])
	}
	pkg := comps["container-package:oci-demo:2.0:apk:openssl:3.0.1-r0"]
	if pkg == nil || pkg.Name != "openssl" || pkg.Version != "3.0.1-r0" {
		t.Fatalf("OCI package component = %+v", pkg)
	}
	rules := map[string]int{}
	for _, finding := range st.telemetry.Findings {
		if strings.HasPrefix(finding.PolicyRuleId, "IMAGE-") {
			rules[finding.PolicyRuleId]++
		}
	}
	want := map[string]int{
		"IMAGE-TLS-WEAK-CIPHER":      2,
		"IMAGE-CRYPTO-POLICY-LEGACY": 1,
		"IMAGE-PRIVATE-KEY-MATERIAL": 1,
	}
	if !reflectRulesEqual(rules, want) {
		t.Fatalf("OCI manual rules = %v, want %v", rules, want)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["archive_format"] != "oci-layout" || resp["images"] != float64(1) ||
		resp["layers"] != float64(1) || resp["packages"] != float64(1) ||
		resp["components"] != float64(2) || resp["weak_settings"] != float64(4) {
		t.Fatalf("OCI response = %+v", resp)
	}
}

func TestImportContainerImageValidationIsolationAndRoleGuard(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-b": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importContainerImage))
	do := func(method, path string, body []byte, role, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req = ciTestContext(req, role, tenant)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodGet, "/api/imports/container-image?source=x", nil, "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", w.Code)
	}
	valid := buildDockerImageArchive(t)
	if w := do(http.MethodPost, "/api/imports/container-image?source=x", valid, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/container-image", valid, "operator", "tenant-a"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "host_uuid or source") {
		t.Fatalf("missing identity = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/imports/container-image?host_uuid=host-b", valid, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant host = %d %s", w.Code, w.Body.String())
	}
	manyImages := strings.Builder{}
	manyImages.WriteString("[")
	for i := 0; i < containerImageMaxImages+1; i++ {
		if i > 0 {
			manyImages.WriteString(",")
		}
		fmt.Fprintf(&manyImages, `{"Config":"config.json","RepoTags":["img-%d:1"],"Layers":["layer.tar"]}`, i)
	}
	manyImages.WriteString("]")
	tooManyImages := makeTestTar(t, map[string][]byte{
		"manifest.json": []byte(manyImages.String()),
		"config.json":   []byte(`{"architecture":"amd64","os":"linux"}`),
		"layer.tar":     makeTestTar(t, nil),
	})
	for _, tc := range []struct {
		name string
		body []byte
		code int
		msg  string
	}{
		{"empty", nil, http.StatusBadRequest, "container image archive is empty"},
		{"garbage", []byte("not a tar archive"), http.StatusBadRequest, "invalid container image archive"},
		{"empty tar", makeTestTar(t, nil), http.StatusBadRequest, "must contain manifest.json"},
		{"bad docker manifest", makeTestTar(t, map[string][]byte{"manifest.json": []byte("{bad")}), http.StatusBadRequest, "invalid Docker manifest.json"},
		{"no images manifest", makeTestTar(t, map[string][]byte{"manifest.json": []byte("[]")}), http.StatusBadRequest, "contains no images"},
		{"missing config", makeTestTar(t, map[string][]byte{"manifest.json": []byte(`[{"Config":"config.json","RepoTags":["x:1"],"Layers":["layer.tar"]}]`)}), http.StatusBadRequest, "config config.json is missing"},
		{"missing layer", makeTestTar(t, map[string][]byte{
			"manifest.json": []byte(`[{"Config":"config.json","RepoTags":["x:1"],"Layers":["missing.tar"]}]`),
			"config.json":   []byte(`{"architecture":"amd64","os":"linux"}`),
		}), http.StatusBadRequest, "layer missing.tar is missing"},
		{"bad oci index", makeTestTar(t, map[string][]byte{
			"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`),
			"index.json": []byte("{bad"),
		}), http.StatusBadRequest, "invalid OCI index.json"},
		{"empty oci index", makeTestTar(t, map[string][]byte{
			"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`),
			"index.json": []byte(`{"manifests":[]}`),
		}), http.StatusBadRequest, "contains no manifests"},
		{"bad oci digest", makeTestTar(t, map[string][]byte{
			"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`),
			"index.json": []byte(`{"manifests":[{"digest":"../escape"}]}`),
		}), http.StatusBadRequest, "invalid OCI digest"},
		{"too many images", tooManyImages, http.StatusRequestEntityTooLarge, "too many images"},
	} {
		w := do(http.MethodPost, "/api/imports/container-image?source=validate", tc.body, "operator", "tenant-a")
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("validation %s = %d %s, want %d containing %q", tc.name, w.Code, w.Body.String(), tc.code, tc.msg)
		}
	}
	simple := makeTestTar(t, map[string][]byte{
		"manifest.json": []byte(`[{"Config":"config.json","RepoTags":["simple:1"],"Layers":["layer.tar"]}]`),
		"config.json":   []byte(`{"architecture":"amd64","os":"linux"}`),
		"layer.tar":     makeTestTar(t, nil),
	})
	simpleAPI := &API{store: &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}}
	req := httptest.NewRequest(http.MethodPost, "/api/imports/container-image?host_uuid=host-simple", bytes.NewReader(simple))
	req = ciTestContext(req, "operator", "tenant-a")
	w := httptest.NewRecorder()
	RequireRole([]string{"operator", "admin"})(http.HandlerFunc(simpleAPI.importContainerImage)).ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("simple container image import = %d %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["format"] != "container-image" || resp["archive_format"] != "docker-archive" ||
		resp["images"] != float64(1) || resp["layers"] != float64(1) || resp["packages"] != float64(0) ||
		resp["components"] != float64(1) || resp["weak_settings"] != float64(0) ||
		resp["host_uuid"] != "host-simple" || resp["hostname"] != "container-image-import" {
		t.Fatalf("simple container image response = %+v", resp)
	}
}
