package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
)

func sampleGitDiff() string {
	keyHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
	return strings.Join([]string{
		"diff --git a/conf/nginx.conf b/conf/nginx.conf",
		"index 1111111..2222222 100644",
		"--- a/conf/nginx.conf",
		"+++ b/conf/nginx.conf",
		"@@ -1,2 +1,4 @@",
		" ssl_protocols TLSv1.2;",
		"+ssl_protocols TLSv1 TLSv1.1;",
		"+ssl_ciphers HIGH:!aNULL:!MD5:RC4-SHA;",
		" keepalive_timeout 65;",
		"diff --git a/deploy/app.yaml b/deploy/app.yaml",
		"--- a/deploy/app.yaml",
		"+++ b/deploy/app.yaml",
		"@@ -1,1 +1,4 @@",
		" apiVersion: v1",
		"+  NODE_TLS_REJECT_UNAUTHORIZED: \"0\"",
		"+  SECRET_TOKEN: \"TLSv1.0 SENSITIVE-DO-NOT-INGEST\"",
		"+  requests: verify=False",
		"diff --git a/src/crypto.go b/src/crypto.go",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/src/crypto.go",
		"@@ -0,0 +1,9 @@",
		"+package crypto",
		"+// md5.New() in comment should be ignored",
		"+func weak() {",
		"+\th := md5.New()",
		"+\t_ = h",
		"+\tcfg := &tls.Config{InsecureSkipVerify: true}",
		"+\t_, _ = rsa.GenerateKey(rand.Reader, 1024)",
		"+\t_ = Cipher.getInstance(\"AES/ECB/PKCS5Padding\")",
		"+}",
		"diff --git a/secrets/id_rsa b/secrets/id_rsa",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/secrets/id_rsa",
		"@@ -0,0 +1,2 @@",
		"+" + keyHeader,
		"+AAAA",
		"diff --git a/deploy/Dockerfile b/deploy/Dockerfile",
		"--- a/deploy/Dockerfile",
		"+++ b/deploy/Dockerfile",
		"@@ -1,1 +1,2 @@",
		" FROM alpine",
		"+RUN update-crypto-policies --set LEGACY",
		"diff --git a/old/legacy.conf b/old/legacy.conf",
		"deleted file mode 100644",
		"--- a/old/legacy.conf",
		"+++ /dev/null",
		"@@ -1,1 +0,0 @@",
		"-ssl_protocols TLSv1;",
		"diff --git a/blob.bin b/blob.bin",
		"Binary files a/blob.bin and b/blob.bin differ",
	}, "\n")
}

func TestImportGitDiffCreatesComponentsFindingsAndPRComment(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importGitDiff))
	req := httptest.NewRequest(http.MethodPost,
		"/api/imports/git-diff?source=github%3Aorg%2Frepo%3Apr%3A42&provider=github&repository=org%2Frepo&change_id=42&title=Harden+TLS",
		strings.NewReader(sampleGitDiff()))
	req = ciTestContext(req, "operator", "tenant-a")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("git diff import = %d body=%s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured import: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	source := "github:org/repo:pr:42"
	wantHost := importGitDiffSourceHostUUID(source)
	if !strings.HasPrefix(wantHost, "git-") || len(wantHost) != len("git-")+12 || importGitDiffSourceHostUUID(source) != wantHost {
		t.Fatalf("source host uuid = %q", wantHost)
	}
	if st.agent.HostUuid != wantHost || st.agent.Hostname != source ||
		st.agent.AgentVersion != "git-diff-import" || st.agent.OsName != "git" || st.agent.OsVersion != "diff" ||
		len(st.agent.Capabilities) != 1 || st.agent.Capabilities[0] != "git-diff-import" {
		t.Fatalf("agent registration = %+v want host %s", st.agent, wantHost)
	}
	comps := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		comps[comp.BomRef] = comp
		if comp.Language != "git-diff" || comp.ComponentType != "source-file" || !comp.Reachable ||
			comp.Version != "diff" || comp.FilePath != comp.Name {
			t.Fatalf("malformed Git component: %+v", comp)
		}
	}
	if len(comps) != 5 {
		t.Fatalf("components = %d, want 5: %+v", len(comps), comps)
	}
	for _, path := range []string{"conf/nginx.conf", "deploy/app.yaml", "src/crypto.go", "secrets/id_rsa", "deploy/Dockerfile"} {
		ref := "git-file:org/repo:" + path
		comp := comps[ref]
		if comp == nil || comp.Name != path || comp.FilePath != path {
			t.Fatalf("missing/malformed component %s: %+v", ref, comp)
		}
	}
	if _, exists := comps["git-file:org/repo:old/legacy.conf"]; exists {
		t.Fatal("deleted file must not be ingested as a component")
	}
	manualRules := map[string]int{}
	for _, finding := range st.telemetry.Findings {
		switch finding.PolicyRuleId {
		case "GIT-TLS-WEAK-PROTOCOL", "GIT-TLS-WEAK-CIPHER", "GIT-TLS-VERIFY-DISABLED",
			"GIT-CRYPTO-POLICY-LEGACY", "GIT-WEAK-ALGORITHM", "GIT-WEAK-KEY-SIZE", "GIT-PRIVATE-KEY-MATERIAL":
			manualRules[finding.PolicyRuleId]++
			if !strings.HasPrefix(finding.FindingId, "git-") || !strings.HasPrefix(finding.AssetRef, "git:org/repo#") ||
				finding.Description == "" || finding.Title == "" || finding.Severity != 4 {
				t.Fatalf("malformed Git finding: %+v", finding)
			}
			switch finding.PolicyRuleId {
			case "GIT-TLS-WEAK-PROTOCOL", "GIT-TLS-WEAK-CIPHER", "GIT-TLS-VERIFY-DISABLED", "GIT-CRYPTO-POLICY-LEGACY":
				if finding.MigrationProfile != "enable-tls13-hybrid" {
					t.Fatalf("TLS finding profile = %+v", finding)
				}
			case "GIT-WEAK-ALGORITHM", "GIT-WEAK-KEY-SIZE":
				if finding.MigrationProfile != "pqc-certificate-migration" {
					t.Fatalf("algorithm finding profile = %+v", finding)
				}
			case "GIT-PRIVATE-KEY-MATERIAL":
				if finding.MigrationProfile != "rotate-baked-keys" {
					t.Fatalf("secret finding profile = %+v", finding)
				}
			}
		}
		if strings.Contains(finding.Description, "SENSITIVE-DO-NOT-INGEST") ||
			strings.Contains(finding.Description, "PRIVATE KEY") || strings.Contains(finding.AssetRef, "SENSITIVE") {
			t.Fatalf("finding leaked added line content: %+v", finding)
		}
	}
	wantRules := map[string]int{
		"GIT-TLS-WEAK-PROTOCOL":    3,
		"GIT-TLS-WEAK-CIPHER":      2,
		"GIT-TLS-VERIFY-DISABLED":  3,
		"GIT-CRYPTO-POLICY-LEGACY": 1,
		"GIT-WEAK-ALGORITHM":       2,
		"GIT-WEAK-KEY-SIZE":        1,
		"GIT-PRIVATE-KEY-MATERIAL": 1,
	}
	if !reflect.DeepEqual(manualRules, wantRules) {
		t.Fatalf("manual rules = %v, want %v", manualRules, wantRules)
	}
	if len(st.telemetry.Findings) < 13 {
		t.Fatalf("findings = %d, want at least 13", len(st.telemetry.Findings))
	}
	// Verify exact line numbers/references for representative added lines and removed/comment exclusions.
	assertFinding := func(rule, assetRef, algorithm string) {
		t.Helper()
		for _, finding := range st.telemetry.Findings {
			if finding.PolicyRuleId == rule && finding.AssetRef == assetRef && finding.Algorithm == algorithm {
				return
			}
		}
		t.Fatalf("missing finding rule=%s assetRef=%s algorithm=%s in %+v", rule, assetRef, algorithm, st.telemetry.Findings)
	}
	assertFinding("GIT-TLS-WEAK-PROTOCOL", "git:org/repo#conf/nginx.conf:2", "TLSv1.0")
	assertFinding("GIT-TLS-WEAK-PROTOCOL", "git:org/repo#conf/nginx.conf:2", "TLSv1.1")
	assertFinding("GIT-TLS-WEAK-CIPHER", "git:org/repo#conf/nginx.conf:3", "RC4")
	assertFinding("GIT-TLS-WEAK-CIPHER", "git:org/repo#conf/nginx.conf:3", "SHA1")
	assertFinding("GIT-TLS-VERIFY-DISABLED", "git:org/repo#deploy/app.yaml:2", "TLS-VERIFY-DISABLED")
	assertFinding("GIT-TLS-WEAK-PROTOCOL", "git:org/repo#deploy/app.yaml:3", "TLSv1.0")
	assertFinding("GIT-TLS-VERIFY-DISABLED", "git:org/repo#deploy/app.yaml:4", "TLS-VERIFY-DISABLED")
	assertFinding("GIT-WEAK-ALGORITHM", "git:org/repo#src/crypto.go:4", "MD5")
	assertFinding("GIT-TLS-VERIFY-DISABLED", "git:org/repo#src/crypto.go:6", "TLS-VERIFY-DISABLED")
	assertFinding("GIT-WEAK-KEY-SIZE", "git:org/repo#src/crypto.go:7", "RSA-1024")
	assertFinding("GIT-WEAK-ALGORITHM", "git:org/repo#src/crypto.go:8", "AES-ECB")
	assertFinding("GIT-PRIVATE-KEY-MATERIAL", "git:org/repo#secrets/id_rsa:1", "private-key")
	assertFinding("GIT-CRYPTO-POLICY-LEGACY", "git:org/repo#deploy/Dockerfile:2", "LEGACY-SYSTEM-CRYPTO-POLICY")
	for _, finding := range st.telemetry.Findings {
		if strings.Contains(finding.AssetRef, "src/crypto.go:2") || strings.Contains(finding.AssetRef, "old/legacy.conf") {
			t.Fatalf("comment/deleted line should not produce finding: %+v", finding)
		}
	}
	var resp struct {
		Status            string         `json:"status"`
		TenantID          string         `json:"tenant_id"`
		HostUUID          string         `json:"host_uuid"`
		Hostname          string         `json:"hostname"`
		Format            string         `json:"format"`
		Provider          string         `json:"provider"`
		Repository        string         `json:"repository"`
		ChangeID          string         `json:"change_id"`
		Title             string         `json:"title"`
		Files             int            `json:"files"`
		Components        int            `json:"components"`
		WeakSettings      int            `json:"weak_settings"`
		Findings          int            `json:"findings"`
		FindingsTruncated bool           `json:"findings_truncated"`
		Rules             map[string]int `json:"rules"`
		CommentBody       string         `json:"comment_body"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "imported" || resp.TenantID != "tenant-a" || resp.HostUUID != wantHost ||
		resp.Hostname != source || resp.Format != "git-diff" || resp.Provider != "github" ||
		resp.Repository != "org/repo" || resp.ChangeID != "42" || resp.Title != "Harden TLS" ||
		resp.Files != 5 || resp.Components != 5 || resp.WeakSettings != 13 ||
		resp.Findings != len(st.telemetry.Findings) || resp.FindingsTruncated ||
		!reflect.DeepEqual(resp.Rules, wantRules) {
		t.Fatalf("git diff response = %+v", resp)
	}
	if !strings.Contains(resp.CommentBody, "## Janus CryptoBOM PR crypto review") ||
		!strings.Contains(resp.CommentBody, "github org/repo#42 — Harden TLS") ||
		!strings.Contains(resp.CommentBody, "Reviewed 5 changed file(s); found 13 crypto finding(s).") ||
		!strings.Contains(resp.CommentBody, "`GIT-TLS-WEAK-PROTOCOL` at `git:org/repo#conf/nginx.conf:2` — `TLSv1.0`") ||
		strings.Contains(resp.CommentBody, "SENSITIVE-DO-NOT-INGEST") ||
		strings.Contains(resp.CommentBody, "PRIVATE KEY") {
		t.Fatalf("comment body = %q", resp.CommentBody)
	}
	if strings.Contains(w.Body.String(), "SENSITIVE-DO-NOT-INGEST") || strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Fatalf("response leaked added line content: %s", w.Body.String())
	}
	if len(st.audits) != 1 || st.audits[0].Action != "GIT_DIFF_IMPORT" ||
		!strings.Contains(st.audits[0].Details, "provider=github") ||
		!strings.Contains(st.audits[0].Details, "repository=org/repo") ||
		!strings.Contains(st.audits[0].Details, "change_id=42") ||
		!strings.Contains(st.audits[0].Details, "files=5") ||
		!strings.Contains(st.audits[0].Details, "components=5") ||
		!strings.Contains(st.audits[0].Details, "weak_settings=13") ||
		!strings.Contains(st.audits[0].Details, "findings="+intStr(int64(len(st.telemetry.Findings)))) {
		t.Fatalf("audits = %+v", st.audits)
	}
}

func TestImportGitDiffValidationIsolationAndRoleGuard(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-b": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importGitDiff))
	do := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = ciTestContext(req, role, tenant)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodGet, "/api/imports/git-diff?source=x", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/git-diff?source=x", sampleGitDiff(), "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/git-diff", sampleGitDiff(), "operator", "tenant-a"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "host_uuid or source") {
		t.Fatalf("missing identity = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/imports/git-diff?host_uuid=host-b", sampleGitDiff(), "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant host = %d %s", w.Code, w.Body.String())
	}
	deletedOnly := "diff --git a/old b/old\n--- a/old\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-x\n"
	traversalDiff := "diff --git a/../etc/passwd b/../etc/passwd\n--- a/../etc/passwd\n+++ b/../etc/passwd\n@@ -0,0 +1,1 @@\n+x\n"
	badHunk := "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ bad @@\n+x\n"
	for _, tc := range []struct {
		name string
		path string
		body string
		code int
		msg  string
	}{
		{"empty", "/api/imports/git-diff?source=validate", "", http.StatusBadRequest, "Git diff is empty"},
		{"no headers", "/api/imports/git-diff?source=validate", "hello world", http.StatusBadRequest, "must contain unified diff file headers"},
		{"bad hunk", "/api/imports/git-diff?source=validate", badHunk, http.StatusBadRequest, "invalid unified diff hunk header"},
		{"traversal", "/api/imports/git-diff?source=validate", traversalDiff, http.StatusBadRequest, "parent traversal"},
		{"deleted only", "/api/imports/git-diff?source=validate", deletedOnly, http.StatusBadRequest, "contains no changed files"},
		{"bad provider", "/api/imports/git-diff?source=validate&provider=BAD%20PROVIDER", sampleGitDiff(), http.StatusBadRequest, "provider"},
		{"bad repository", "/api/imports/git-diff?source=validate&repository=bad%20repo", sampleGitDiff(), http.StatusBadRequest, "repository"},
		{"bad change id", "/api/imports/git-diff?source=validate&change_id=bad%20id", sampleGitDiff(), http.StatusBadRequest, "change_id"},
		{"bad title", "/api/imports/git-diff?source=validate&title=bad%0Aline", sampleGitDiff(), http.StatusBadRequest, "title"},
	} {
		w := do(http.MethodPost, tc.path, tc.body, "operator", "tenant-a")
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("validation %s = %d %s, want %d containing %q", tc.name, w.Code, w.Body.String(), tc.code, tc.msg)
		}
	}
	var manyFiles strings.Builder
	for i := 0; i < gitDiffMaxFiles+1; i++ {
		fmt.Fprintf(&manyFiles, "diff --git a/f%d b/f%d\n--- a/f%d\n+++ b/f%d\n@@ -0,0 +1,1 @@\n+x\n", i, i, i, i)
	}
	if w := do(http.MethodPost, "/api/imports/git-diff?source=validate", manyFiles.String(), "operator", "tenant-a"); w.Code != http.StatusRequestEntityTooLarge ||
		!strings.Contains(w.Body.String(), "too many changed files") {
		t.Fatalf("too many files = %d %s", w.Code, w.Body.String())
	}
	var manyLines strings.Builder
	manyLines.WriteString("diff --git a/big b/big\n--- a/big\n+++ b/big\n@@ -0,0 +1,20001 @@\n")
	for i := 0; i < gitDiffMaxAddedLines+1; i++ {
		manyLines.WriteString("+x\n")
	}
	if w := do(http.MethodPost, "/api/imports/git-diff?source=validate", manyLines.String(), "operator", "tenant-a"); w.Code != http.StatusRequestEntityTooLarge ||
		!strings.Contains(w.Body.String(), "too many added lines") {
		t.Fatalf("too many lines = %d %s", w.Code, w.Body.String())
	}
	simple := "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,1 +1,2 @@\n # Title\n+hello\n"
	simpleAPI := &API{store: &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}}
	req := httptest.NewRequest(http.MethodPost, "/api/imports/git-diff?host_uuid=host-simple", strings.NewReader(simple))
	req = ciTestContext(req, "operator", "tenant-a")
	w := httptest.NewRecorder()
	RequireRole([]string{"operator", "admin"})(http.HandlerFunc(simpleAPI.importGitDiff)).ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("simple git diff import = %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Format       string         `json:"format"`
		Provider     string         `json:"provider"`
		HostUUID     string         `json:"host_uuid"`
		Hostname     string         `json:"hostname"`
		Files        int            `json:"files"`
		Components   int            `json:"components"`
		WeakSettings int            `json:"weak_settings"`
		Findings     int            `json:"findings"`
		Rules        map[string]int `json:"rules"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Format != "git-diff" || resp.Provider != "generic" || resp.HostUUID != "host-simple" ||
		resp.Hostname != "git-diff-import" || resp.Files != 1 || resp.Components != 1 ||
		resp.WeakSettings != 0 || resp.Findings != 0 || len(resp.Rules) != 0 {
		t.Fatalf("simple git diff response = %+v", resp)
	}
}
