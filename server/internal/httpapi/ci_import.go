package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	ciImportMaxBytes = 1 << 20
	ciImportMaxJobs  = 500
)

var errCITooManyJobs = errors.New("too many CI jobs (max 500)")

var (
	ciInlineProtocolRE       = regexp.MustCompile(`(?i)(?:tls|ssl)[-_]?(?:min[-_]?)?(?:version|protocols?)\s*(?:=|:|\s)\s*["']?(tlsv?1\.[01]|tlsv1|sslv[23]|1\.[01])(?:[\s"',;)]|$)`)
	ciInlineCipherRE         = regexp.MustCompile(`(?i)(?:tls|ssl)[-_]?(?:ciphers?|cipher[-_]?suites?)\s*(?:=|:|\s)\s*["']?([a-z0-9_+,:.!@-]+)`)
	ciInlineCliCipherRE      = regexp.MustCompile(`(?i)(?:^|\s)(?:--ciphers|--ciphersuites|-ciphers)\s*[= ]\s*["']?([a-z0-9_+,:.!@-]+)`)
	ciInlineVerifyEnvRE      = regexp.MustCompile(`(?i)\b(node_tls_reject_unauthorized|pythonhttpsverify|git_ssl_no_verify|npm_config_strict_ssl|strict_ssl)\s*=\s*["']?([a-z0-9]+)`)
	ciInlineSslVerifyFalseRE = regexp.MustCompile(`(?i)\b(?:sslverify|strict-ssl|strict_ssl)\s*(?:=\s*|\s+)(?:false|0|no)\b`)
	ciInlineWeakFlag10RE     = regexp.MustCompile(`(?i)(?:^|\s)(?:--tlsv1[._]0(?:\s|$)|--tls-max[=\s]+["']?1\.0(?:\s|$)|-tls1(?:_0)?(?:\s|$)|-ssl[23](?:\s|$))`)
	ciInlineWeakFlag11RE     = regexp.MustCompile(`(?i)(?:^|\s)(?:--tlsv1[._]1(?:\s|$)|--tls-max[=\s]+["']?1\.1(?:\s|$)|-tls1_1(?:\s|$))`)
)

func importCISourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-ci:" + source))
	return "ci-" + hex.EncodeToString(sum[:6])
}

type ciImportIssue struct {
	Rule             string
	Severity         int32
	Title            string
	Description      string
	AssetRef         string
	Algorithm        string
	MigrationProfile string
}

type ciImportResult struct {
	Jobs         int
	Components   []*pb.CbomComponent
	Issues       []ciImportIssue
	WeakSettings int
}

func ciIssueID(hostUUID string, issue ciImportIssue) string {
	sum := sha256.Sum256([]byte(hostUUID + "|" + issue.Rule + "|" + issue.AssetRef + "|" + issue.Algorithm))
	return "ci-" + hex.EncodeToString(sum[:8])
}

func (r *ciImportResult) addComponent(ref, name, provider string) *pb.CbomComponent {
	for _, comp := range r.Components {
		if comp.BomRef == ref {
			return comp
		}
	}
	comp := &pb.CbomComponent{
		BomRef: ref, Name: cfnClip(name, 160), Version: provider,
		ComponentType: "ci-job", FilePath: ref, Language: "ci-workflow", Reachable: true,
	}
	r.Components = append(r.Components, comp)
	return comp
}

func (r *ciImportResult) addAlgorithm(comp *pb.CbomComponent, name string) {
	if comp == nil || name == "" {
		return
	}
	for _, alg := range comp.Algorithms {
		if strings.EqualFold(alg.Name, name) {
			return
		}
	}
	comp.Algorithms = append(comp.Algorithms, &pb.CryptoAlgorithm{
		Name: name, Family: "tls", Status: "weak-config", Confidence: 0.9,
	})
}

func (r *ciImportResult) addIssue(issue ciImportIssue) {
	r.WeakSettings++
	r.Issues = append(r.Issues, issue)
}

func ciVerifyDisabled(key, value string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "node_tls_reject_unauthorized", "pythonhttpsverify", "npm_config_strict_ssl", "strict_ssl":
		v := strings.ToLower(strings.TrimSpace(value))
		return v == "0" || v == "false" || v == "no"
	case "git_ssl_no_verify":
		v := strings.ToLower(strings.TrimSpace(value))
		return v == "1" || v == "true" || v == "yes"
	}
	return terraformVerifyDisabled(key, value)
}

func scanCIValue(result *ciImportResult, comp *pb.CbomComponent, ref, provider, context, key, value string) {
	setting := cfnClip(context+":"+key, 160)
	assetBase := ref + "#" + setting
	if ciVerifyDisabled(key, value) {
		result.addIssue(ciImportIssue{
			Rule: "CI-TLS-VERIFY-DISABLED", Severity: 4,
			Title: "CI pipeline disables TLS certificate verification",
			Description: fmt.Sprintf(
				"%s (%s) disables TLS certificate verification via %s. Remove the override and trust an approved CA bundle.",
				ref, provider, setting),
			AssetRef: assetBase, Algorithm: "TLS-VERIFY-DISABLED", MigrationProfile: "enable-tls13-hybrid",
		})
	}
	if !cfnTLSKey(key) {
		return
	}
	for _, token := range cfnWeakProtocols(key, value) {
		result.addAlgorithm(comp, token)
		result.addIssue(ciImportIssue{
			Rule: "CI-TLS-WEAK-PROTOCOL", Severity: 4,
			Title: "CI pipeline allows weak TLS protocol",
			Description: fmt.Sprintf(
				"%s (%s) configures %s allowing %s. Enforce TLS 1.3 with hybrid PQC key exchange.",
				ref, provider, setting, token),
			AssetRef: assetBase, Algorithm: token, MigrationProfile: "enable-tls13-hybrid",
		})
	}
	for _, token := range cfnWeakCiphers(value) {
		result.addAlgorithm(comp, token)
		result.addIssue(ciImportIssue{
			Rule: "CI-TLS-WEAK-CIPHER", Severity: 4,
			Title: "CI pipeline allows weak TLS cipher",
			Description: fmt.Sprintf(
				"%s (%s) configures %s allowing %s. Remove legacy/export/null ciphers and use TLS 1.3 AEAD suites.",
				ref, provider, setting, token),
			AssetRef: assetBase, Algorithm: token, MigrationProfile: "enable-tls13-hybrid",
		})
	}
}

func scanCIMap(result *ciImportResult, comp *pb.CbomComponent, ref, provider, context string, values map[string]any) {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if cfnSensitiveKey(key) {
			continue
		}
		scalar := k8sString(values[key])
		if scalar == "" {
			continue
		}
		scanCIValue(result, comp, ref, provider, context, key, scalar)
	}
}

func ciLineVerifyDisabled(line string) bool {
	lower := strings.ToLower(line)
	tokens := strings.FieldsFunc(lower, func(r rune) bool {
		return unicode.IsSpace(r) || r == ';' || r == '|' || r == '&'
	})
	hasCurl := false
	for _, token := range tokens {
		t := strings.Trim(token, `"'`)
		if t == "curl" || strings.HasSuffix(t, "/curl") {
			hasCurl = true
			continue
		}
		if hasCurl && (t == "-k" || t == "--insecure" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.Contains(t, "k"))) {
			return true
		}
	}
	if strings.Contains(lower, "wget") && strings.Contains(lower, "--no-check-certificate") {
		return true
	}
	if strings.Contains(lower, "sslverify=false") || strings.Contains(lower, "strict-ssl=false") ||
		strings.Contains(lower, "strict_ssl=false") || ciInlineSslVerifyFalseRE.MatchString(line) {
		return true
	}
	for _, match := range ciInlineVerifyEnvRE.FindAllStringSubmatch(lower, -1) {
		if len(match) >= 3 && ciVerifyDisabled(match[1], match[2]) {
			return true
		}
	}
	return false
}

func ciLineLegacyPolicy(line string) bool {
	lower := strings.ToLower(line)
	if !strings.Contains(lower, "update-crypto-policies") {
		return false
	}
	for _, token := range strings.FieldsFunc(lower, func(r rune) bool {
		return unicode.IsSpace(r) || r == ';' || r == '&' || r == '|'
	}) {
		token = strings.Trim(token, `"'`)
		if token == "legacy" || strings.HasPrefix(token, "legacy:") {
			return true
		}
	}
	return false
}

func scanCIScript(result *ciImportResult, comp *pb.CbomComponent, ref, provider, context, script string) {
	verifyDisabled := false
	legacyPolicy := false
	protocols := map[string]bool{}
	ciphers := map[string]bool{}
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if ciLineVerifyDisabled(trimmed) {
			verifyDisabled = true
		}
		if ciLineLegacyPolicy(trimmed) {
			legacyPolicy = true
		}
		if ciInlineWeakFlag10RE.MatchString(trimmed) {
			protocols["TLSv1.0"] = true
		}
		if ciInlineWeakFlag11RE.MatchString(trimmed) {
			protocols["TLSv1.1"] = true
		}
		for _, match := range ciInlineProtocolRE.FindAllStringSubmatch(trimmed, -1) {
			if len(match) > 1 {
				for _, token := range cfnWeakProtocols("tls_version", match[1]) {
					protocols[token] = true
				}
			}
		}
		for _, match := range ciInlineCipherRE.FindAllStringSubmatch(trimmed, -1) {
			if len(match) > 1 {
				for _, token := range cfnWeakCiphers(match[1]) {
					ciphers[token] = true
				}
			}
		}
		for _, match := range ciInlineCliCipherRE.FindAllStringSubmatch(trimmed, -1) {
			if len(match) > 1 {
				for _, token := range cfnWeakCiphers(match[1]) {
					ciphers[token] = true
				}
			}
		}
	}
	setting := cfnClip(context, 160)
	assetBase := ref + "#" + setting
	if verifyDisabled {
		result.addIssue(ciImportIssue{
			Rule: "CI-TLS-VERIFY-DISABLED", Severity: 4,
			Title: "CI pipeline script disables TLS certificate verification",
			Description: fmt.Sprintf(
				"%s (%s) script %s disables TLS certificate verification (insecure curl/wget/git/npm flags or env overrides).",
				ref, provider, setting),
			AssetRef: assetBase, Algorithm: "TLS-VERIFY-DISABLED", MigrationProfile: "enable-tls13-hybrid",
		})
	}
	if legacyPolicy {
		result.addIssue(ciImportIssue{
			Rule: "CI-CRYPTO-POLICY-LEGACY", Severity: 4,
			Title: "CI pipeline script enables legacy system crypto policy",
			Description: fmt.Sprintf(
				"%s (%s) script %s runs update-crypto-policies --set LEGACY. Use DEFAULT/FUTURE or an explicitly approved policy.",
				ref, provider, setting),
			AssetRef: assetBase + "#policy", Algorithm: "LEGACY-SYSTEM-CRYPTO-POLICY", MigrationProfile: "enable-tls13-hybrid",
		})
	}
	protocolList := make([]string, 0, len(protocols))
	for token := range protocols {
		protocolList = append(protocolList, token)
	}
	sort.Strings(protocolList)
	for _, token := range protocolList {
		result.addAlgorithm(comp, token)
		result.addIssue(ciImportIssue{
			Rule: "CI-TLS-WEAK-PROTOCOL", Severity: 4,
			Title: "CI pipeline script allows weak TLS protocol",
			Description: fmt.Sprintf(
				"%s (%s) script %s configures weak TLS protocol %s. Enforce TLS 1.3 with hybrid PQC key exchange.",
				ref, provider, setting, token),
			AssetRef: assetBase, Algorithm: token, MigrationProfile: "enable-tls13-hybrid",
		})
	}
	cipherList := make([]string, 0, len(ciphers))
	for token := range ciphers {
		cipherList = append(cipherList, token)
	}
	sort.Strings(cipherList)
	for _, token := range cipherList {
		result.addAlgorithm(comp, token)
		result.addIssue(ciImportIssue{
			Rule: "CI-TLS-WEAK-CIPHER", Severity: 4,
			Title: "CI pipeline script allows weak TLS cipher",
			Description: fmt.Sprintf(
				"%s (%s) script %s configures weak TLS cipher %s. Remove legacy/export/null ciphers and use TLS 1.3 AEAD suites.",
				ref, provider, setting, token),
			AssetRef: assetBase, Algorithm: token, MigrationProfile: "enable-tls13-hybrid",
		})
	}
}

func scanGitHubActionsWorkflow(root, jobs map[string]any, result *ciImportResult) error {
	if len(jobs) == 0 {
		return errors.New("CI workflow contains no jobs")
	}
	if len(jobs) > ciImportMaxJobs {
		return errCITooManyJobs
	}
	if env := k8sMap(root["env"]); len(env) > 0 {
		comp := result.addComponent("ci:github:workflow", "workflow", "github-actions")
		scanCIMap(result, comp, "ci:github:workflow", "github-actions", "env", env)
	}
	jobIDs := make([]string, 0, len(jobs))
	for id := range jobs {
		jobIDs = append(jobIDs, id)
	}
	sort.Strings(jobIDs)
	for _, id := range jobIDs {
		display := cfnClip(id, 128)
		if display == "" {
			display = "job"
		}
		ref := "ci:github:" + display
		comp := result.addComponent(ref, display, "github-actions")
		result.Jobs++
		job := k8sMap(jobs[id])
		if len(job) == 0 {
			continue
		}
		if env := k8sMap(job["env"]); len(env) > 0 {
			scanCIMap(result, comp, ref, "github-actions", "env", env)
		}
		steps, _ := job["steps"].([]any)
		for index, rawStep := range steps {
			step := k8sMap(rawStep)
			if step == nil {
				continue
			}
			prefix := fmt.Sprintf("steps[%d]", index+1)
			if env := k8sMap(step["env"]); len(env) > 0 {
				scanCIMap(result, comp, ref, "github-actions", prefix+".env", env)
			}
			if with := k8sMap(step["with"]); len(with) > 0 {
				scanCIMap(result, comp, ref, "github-actions", prefix+".with", with)
			}
			if run := k8sString(step["run"]); run != "" {
				scanCIScript(result, comp, ref, "github-actions", prefix+".run", run)
			}
		}
	}
	return nil
}

func ciGitLabJobCandidate(job map[string]any) bool {
	for _, key := range []string{"script", "before_script", "after_script", "trigger", "extends", "rules"} {
		if _, ok := job[key]; ok {
			return true
		}
	}
	return false
}

func scanGitLabCIWorkflow(root map[string]any, result *ciImportResult) error {
	reserved := map[string]bool{
		"stages": true, "types": true, "variables": true, "default": true, "include": true, "workflow": true,
		"image": true, "services": true, "before_script": true, "after_script": true,
		"cache": true, "spec": true,
	}
	jobIDs := []string{}
	for key, raw := range root {
		if reserved[strings.ToLower(key)] || strings.HasPrefix(key, ".") {
			continue
		}
		job := k8sMap(raw)
		if job != nil && ciGitLabJobCandidate(job) {
			jobIDs = append(jobIDs, key)
		}
	}
	if len(jobIDs) == 0 {
		return errors.New("CI workflow contains no jobs")
	}
	if len(jobIDs) > ciImportMaxJobs {
		return errCITooManyJobs
	}
	sort.Strings(jobIDs)
	if variables := k8sMap(root["variables"]); len(variables) > 0 {
		comp := result.addComponent("ci:gitlab:variables", "variables", "gitlab-ci")
		scanCIMap(result, comp, "ci:gitlab:variables", "gitlab-ci", "variables", variables)
	}
	for _, id := range jobIDs {
		display := cfnClip(id, 128)
		if display == "" {
			display = "job"
		}
		ref := "ci:gitlab:" + display
		comp := result.addComponent(ref, display, "gitlab-ci")
		result.Jobs++
		job := k8sMap(root[id])
		if variables := k8sMap(job["variables"]); len(variables) > 0 {
			scanCIMap(result, comp, ref, "gitlab-ci", "variables", variables)
		}
		for _, field := range []string{"before_script", "script", "after_script"} {
			switch typed := job[field].(type) {
			case string:
				if strings.TrimSpace(typed) != "" {
					scanCIScript(result, comp, ref, "gitlab-ci", field, typed)
				}
			case []any:
				lines := make([]string, 0, len(typed))
				for _, item := range typed {
					if line := k8sString(item); line != "" {
						lines = append(lines, line)
					}
				}
				if len(lines) > 0 {
					scanCIScript(result, comp, ref, "gitlab-ci", field, strings.Join(lines, "\n"))
				}
			}
		}
	}
	return nil
}

func scanCIWorkflow(doc any) (ciImportResult, string, error) {
	result := ciImportResult{Components: []*pb.CbomComponent{}, Issues: []ciImportIssue{}}
	root, ok := normalizeYAMLValue(doc).(map[string]any)
	if !ok || root == nil {
		return result, "", errors.New("CI workflow must be a mapping")
	}
	if jobsRaw, exists := root["jobs"]; exists {
		jobs, ok := jobsRaw.(map[string]any)
		if !ok {
			return result, "", errors.New("GitHub Actions jobs must be a mapping")
		}
		if err := scanGitHubActionsWorkflow(root, jobs, &result); err != nil {
			return result, "", err
		}
		return result, "github-actions", nil
	}
	if err := scanGitLabCIWorkflow(root, &result); err != nil {
		return result, "", err
	}
	return result, "gitlab-ci", nil
}

// importCI handles POST /api/imports/ci: parses a single GitHub Actions
// workflow or GitLab CI YAML/JSON document and ingests synthetic CI job
// components plus deterministic TLS/crypto findings for the caller tenant.
func (a *API) importCI(w http.ResponseWriter, r *http.Request) {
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
		hostUUID = importCISourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "ci-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "ci-import"
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, ciImportMaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "CI workflow is empty"})
		return
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(raw)))
	var doc any
	if err := decoder.Decode(&doc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CI YAML/JSON workflow"})
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CI YAML/JSON workflow"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "CI workflow must contain a single document"})
		return
	}
	scan, provider, err := scanCIWorkflow(doc)
	if err != nil {
		if errors.Is(err, errCITooManyJobs) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "ci", OsVersion: "workflow",
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "ci-import",
		Capabilities: []string{"ci-import"},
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
			FindingId: ciIssueID(hostUUID, issue), Severity: issue.Severity,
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
		Action:   "CI_IMPORT",
		Details: fmt.Sprintf("tenant=%s host_uuid=%s source=%s provider=%s jobs=%d components=%d weak_settings=%d findings=%d",
			tenant, hostUUID, source, provider, scan.Jobs, len(scan.Components), scan.WeakSettings, len(payload.Findings)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":        "imported",
		"tenant_id":     tenant,
		"host_uuid":     hostUUID,
		"hostname":      hostname,
		"format":        "ci",
		"provider":      provider,
		"jobs":          scan.Jobs,
		"components":    len(scan.Components),
		"weak_settings": scan.WeakSettings,
		"findings":      len(payload.Findings),
	})
}
