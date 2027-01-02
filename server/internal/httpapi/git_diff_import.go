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
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	gitDiffImportMaxBytes  = 4 << 20
	gitDiffMaxFiles        = 200
	gitDiffMaxAddedLines   = 20000
	gitDiffMaxIssues       = 500
	gitDiffTLSMigration    = "enable-tls13-hybrid"
	gitDiffKeyMigration    = "pqc-certificate-migration"
	gitDiffSecretMigration = "rotate-baked-keys"
	gitDiffCommentMaxItems = 20
)

var (
	errGitDiffTooManyFiles = errors.New("too many changed files in Git diff (max 200)")
	errGitDiffTooManyLines = errors.New("Git diff has too many added lines (max 20000)")

	gitDiffProviderRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	gitDiffHunkHeaderRE   = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)
	gitDiffWeakHashRE     = regexp.MustCompile(`(?i)(?:hashlib\.(?:md5|sha1)\b|createhash\s*\(\s*["'](?:md5|sha1)["']|messagedigest\.getinstance\s*\(\s*["'](?:md5|sha-?1)["']|\b(?:md5|sha1)\.(?:new|sum)\b|hmac\.new\s*\([^)]*(?:md5|sha1)|openssl_digest\s*\([^)]*["'](?:md5|sha1)["'])`)
	gitDiffWeakCipherRE   = regexp.MustCompile(`(?i)(?:cipher\.getinstance|createcipher(?:iv)?)\s*\(\s*["'][^"']*(?:3des|des|rc4|rc2|blowfish)`)
	gitDiffECBRE          = regexp.MustCompile(`(?i)(?:aes[-_]?(?:128|192|256)[-_]?ecb|aes/ecb|modes\.ecb|aes_ecb)`)
	gitDiffKeySizeRE      = regexp.MustCompile(`(?i)\b(?:rsa[_-]?(?:key[_-]?)?(?:size|bits)|moduluslength)\b\s*[:=]\s*["']?(512|768|1024)\b`)
	gitDiffRSAKeyGenRE    = regexp.MustCompile(`(?i)\brsa\.(?:generatekey|generate_key)\s*\([^)]*?\b(512|768|1024)\b`)
	gitDiffVerifyDirsRE   = regexp.MustCompile(`(?i)\b(?:node_tls_reject_unauthorized|pythonhttpsverify)\s*[:=]\s*["']?(?:0|false|no)\b`)
	gitDiffVerifyGitRE    = regexp.MustCompile(`(?i)\bgit_ssl_no_verify\s*[:=]\s*["']?(?:1|true|yes)\b`)
	gitDiffVerifyStrictRE = regexp.MustCompile(`(?i)\b(?:npm_config_strict_ssl|strict_ssl|strict-ssl)\s*[:=]\s*["']?(?:0|false|no)\b`)
	gitDiffVerifySkipRE   = regexp.MustCompile(`(?i)\b(?:insecureskipverify|insecure_skip_verify|skip_tls_verify|skip_verify)\s*[:=]\s*["']?(?:true|1|yes)\b`)
	gitDiffVerifyFalseRE  = regexp.MustCompile(`(?i)\b(?:verify_ssl|verify_tls|sslverify|ssl_verify|verify)\s*[:=]\s*["']?(?:false|0|no)\b`)
)

func importGitDiffSourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-git-diff:" + source))
	return "git-" + hex.EncodeToString(sum[:6])
}

type gitDiffFinding struct {
	Rule             string
	Severity         int32
	Title            string
	Description      string
	AssetRef         string
	Algorithm        string
	MigrationProfile string
}

type gitDiffResult struct {
	Files             int
	Components        []*pb.CbomComponent
	Findings          []gitDiffFinding
	WeakSettings      int
	FindingsTruncated bool
}

func gitDiffIssueID(hostUUID string, issue gitDiffFinding) string {
	sum := sha256.Sum256([]byte(hostUUID + "|" + issue.Rule + "|" + issue.AssetRef + "|" + issue.Algorithm))
	return "git-" + hex.EncodeToString(sum[:8])
}

func (r *gitDiffResult) addFinding(issue gitDiffFinding) {
	if len(r.Findings) >= gitDiffMaxIssues {
		r.FindingsTruncated = true
		return
	}
	r.WeakSettings++
	r.Findings = append(r.Findings, issue)
}

type gitDiffLineFinding struct {
	Rule      string
	Algorithm string
	Profile   string
	Title     string
	Detail    string
}

func scanGitDiffAddedLine(addedLine string) []gitDiffLineFinding {
	trimmed := strings.TrimSpace(addedLine)
	if trimmed == "" {
		return nil
	}
	for _, prefix := range []string{"//", "#", "/*", "*", "<!--"} {
		if strings.HasPrefix(trimmed, prefix) {
			return nil
		}
	}
	out := []gitDiffLineFinding{}
	seen := map[string]bool{}
	add := func(rule, algorithm, profile, title, detail string) {
		key := rule + "|" + algorithm
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, gitDiffLineFinding{Rule: rule, Algorithm: algorithm, Profile: profile, Title: title, Detail: detail})
	}

	if strings.Contains(addedLine, "BEGIN ") && strings.Contains(addedLine, "PRIVATE KEY-----") {
		add("GIT-PRIVATE-KEY-MATERIAL", "private-key", gitDiffSecretMigration,
			"Git diff adds private key material",
			"Added line contains private key material. Remove baked secrets, rotate affected keys and keep secrets out of source/version control.")
	}

	verifyDisabled := ciLineVerifyDisabled(addedLine)
	if !verifyDisabled {
		for _, re := range []*regexp.Regexp{
			gitDiffVerifyDirsRE, gitDiffVerifyGitRE, gitDiffVerifyStrictRE,
			gitDiffVerifySkipRE, gitDiffVerifyFalseRE,
		} {
			if re.MatchString(addedLine) {
				verifyDisabled = true
				break
			}
		}
	}
	if verifyDisabled {
		add("GIT-TLS-VERIFY-DISABLED", "TLS-VERIFY-DISABLED", gitDiffTLSMigration,
			"Git diff disables TLS certificate verification",
			"Added line disables TLS certificate verification. Remove the insecure override and trust an approved CA bundle.")
	}

	if ciLineLegacyPolicy(addedLine) {
		add("GIT-CRYPTO-POLICY-LEGACY", "LEGACY-SYSTEM-CRYPTO-POLICY", gitDiffTLSMigration,
			"Git diff enables legacy system crypto policy",
			"Added line configures update-crypto-policies LEGACY. Use DEFAULT/FUTURE or an explicitly approved policy.")
	}

	protocols := map[string]bool{}
	for _, token := range k8sWeakProtocolVersions(addedLine, "") {
		protocols[token] = true
	}
	if ciInlineWeakFlag10RE.MatchString(addedLine) {
		protocols["TLSv1.0"] = true
	}
	if ciInlineWeakFlag11RE.MatchString(addedLine) {
		protocols["TLSv1.1"] = true
	}
	protocolTokens := make([]string, 0, len(protocols))
	for token := range protocols {
		protocolTokens = append(protocolTokens, token)
	}
	sort.Strings(protocolTokens)
	for _, token := range protocolTokens {
		add("GIT-TLS-WEAK-PROTOCOL", token, gitDiffTLSMigration,
			"Git diff configures a weak TLS protocol",
			fmt.Sprintf("Added line configures %s. Enforce TLS 1.3 with hybrid PQC key exchange.", token))
	}

	if strings.Contains(strings.ToLower(addedLine), "cipher") {
		for _, token := range containerImageWeakCipherTokens(addedLine) {
			add("GIT-TLS-WEAK-CIPHER", token, gitDiffTLSMigration,
				"Git diff configures a weak TLS cipher",
				fmt.Sprintf("Added line configures weak cipher token %s. Remove legacy/export/null ciphers and use TLS 1.3 AEAD suites.", token))
		}
	}

	if match := gitDiffWeakHashRE.FindString(addedLine); match != "" {
		lower := strings.ToLower(match)
		token := "SHA-1"
		if strings.Contains(lower, "md5") {
			token = "MD5"
		}
		add("GIT-WEAK-ALGORITHM", token, gitDiffKeyMigration,
			"Git diff introduces a weak hash algorithm",
			fmt.Sprintf("Added line uses weak hash algorithm %s. Use SHA-256+ or plan ML-DSA/SLH-DSA migration.", token))
	}
	if match := gitDiffWeakCipherRE.FindString(addedLine); match != "" {
		lower := strings.ToLower(match)
		token := "DES"
		switch {
		case strings.Contains(lower, "3des"), strings.Contains(lower, "desede"):
			token = "3DES"
		case strings.Contains(lower, "rc4"):
			token = "RC4"
		case strings.Contains(lower, "rc2"):
			token = "RC2"
		case strings.Contains(lower, "blowfish"):
			token = "Blowfish"
		}
		add("GIT-WEAK-ALGORITHM", token, gitDiffKeyMigration,
			"Git diff introduces a legacy cipher algorithm",
			fmt.Sprintf("Added line uses legacy cipher algorithm %s. Use AES-GCM/ChaCha20-Poly1305 or PQC algorithms.", token))
	}
	if gitDiffECBRE.MatchString(addedLine) {
		add("GIT-WEAK-ALGORITHM", "AES-ECB", gitDiffKeyMigration,
			"Git diff introduces an ECB block mode",
			"Added line uses ECB block mode. Use an authenticated mode (GCM/CCM/ChaCha20-Poly1305) or PQC hybrid encryption.")
	}
	if match := gitDiffKeySizeRE.FindStringSubmatch(addedLine); len(match) > 1 {
		token := "RSA-" + match[1]
		add("GIT-WEAK-KEY-SIZE", token, gitDiffKeyMigration,
			"Git diff introduces an undersized RSA key",
			fmt.Sprintf("Added line configures %s. Use >=2048-bit RSA or migrate to ML-KEM/ML-DSA.", token))
	} else if match := gitDiffRSAKeyGenRE.FindStringSubmatch(addedLine); len(match) > 1 {
		token := "RSA-" + match[1]
		add("GIT-WEAK-KEY-SIZE", token, gitDiffKeyMigration,
			"Git diff introduces an undersized RSA key",
			fmt.Sprintf("Added line generates %s. Use >=2048-bit RSA or migrate to ML-KEM/ML-DSA.", token))
	}
	return out
}

func parseGitDiffPath(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if tab := strings.Index(value, "\t"); tab >= 0 {
		value = strings.TrimSpace(value[:tab])
	}
	if value == "" {
		return "", errors.New("Git diff contains an invalid empty file path")
	}
	if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
	}
	if value == "/dev/null" {
		return "", nil
	}
	value = strings.TrimPrefix(value, "b/")
	value = strings.TrimPrefix(value, "a/")
	value = strings.TrimPrefix(value, "./")
	if len(value) == 0 || len(value) > 300 {
		return "", errors.New("Git diff contains an invalid file path")
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("Git diff contains a file path with control characters")
		}
	}
	for _, segment := range strings.Split(strings.ReplaceAll(value, "\\", "/"), "/") {
		if segment == ".." {
			return "", errors.New("Git diff contains a file path with parent traversal")
		}
	}
	return value, nil
}

func parseGitHunkHeader(line string) (newStart, oldCount, newCount int, ok bool) {
	match := gitDiffHunkHeaderRE.FindStringSubmatch(line)
	if match == nil {
		return 0, 0, 0, false
	}
	newStart, err := strconv.Atoi(match[3])
	if err != nil {
		return 0, 0, 0, false
	}
	oldCount = 1
	if match[2] != "" {
		if parsed, err := strconv.Atoi(match[2]); err == nil {
			oldCount = parsed
		}
	}
	newCount = 1
	if match[4] != "" {
		if parsed, err := strconv.Atoi(match[4]); err == nil {
			newCount = parsed
		}
	}
	return newStart, oldCount, newCount, true
}

func parseAndScanGitDiff(diffText, changeKey string) (gitDiffResult, error) {
	result := gitDiffResult{Components: []*pb.CbomComponent{}, Findings: []gitDiffFinding{}}
	seenFiles := map[string]bool{}
	componentRefs := map[string]bool{}
	lines := strings.Split(strings.ReplaceAll(diffText, "\r\n", "\n"), "\n")
	sawHeader := false
	inHunk := false
	currentPath := ""
	newLine := 0
	oldRemaining := 0
	newRemaining := 0
	addedLines := 0
	startHunk := func(line string) error {
		start, oldCount, newCount, ok := parseGitHunkHeader(line)
		if !ok {
			return errors.New("invalid unified diff hunk header")
		}
		newLine = start
		oldRemaining = oldCount
		newRemaining = newCount
		inHunk = oldCount > 0 || newCount > 0
		return nil
	}
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		if strings.HasPrefix(line, "diff --git ") {
			inHunk = false
			currentPath = ""
			continue
		}
		if inHunk && oldRemaining == 0 && newRemaining == 0 {
			inHunk = false
			i--
			continue
		}
		if !inHunk {
			if strings.HasPrefix(line, "+++ ") {
				sawHeader = true
				filePath, err := parseGitDiffPath(strings.TrimPrefix(line, "+++ "))
				if err != nil {
					return result, err
				}
				currentPath = filePath
				if filePath != "" && !seenFiles[filePath] {
					if len(seenFiles) >= gitDiffMaxFiles {
						return result, errGitDiffTooManyFiles
					}
					seenFiles[filePath] = true
					result.Files++
					ref := cfnClip("git-file:"+changeKey+":"+filePath, 260)
					if !componentRefs[ref] {
						componentRefs[ref] = true
						result.Components = append(result.Components, &pb.CbomComponent{
							BomRef: ref, Name: filePath, Version: "diff",
							ComponentType: "source-file", FilePath: filePath,
							Language: "git-diff", Reachable: true,
						})
					}
				}
				continue
			}
			if strings.HasPrefix(line, "@@") {
				if err := startHunk(line); err != nil {
					return result, err
				}
			}
			continue
		}
		if strings.HasPrefix(line, "@@") {
			if err := startHunk(line); err != nil {
				return result, err
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, `\`) {
			continue
		}
		switch line[0] {
		case '+':
			if newRemaining <= 0 {
				inHunk = false
				i--
				continue
			}
			newRemaining--
			addedLines++
			if addedLines > gitDiffMaxAddedLines {
				return result, errGitDiffTooManyLines
			}
			if currentPath != "" {
				assetRef := fmt.Sprintf("git:%s#%s:%d", changeKey, currentPath, newLine)
				for _, finding := range scanGitDiffAddedLine(line[1:]) {
					result.addFinding(gitDiffFinding{
						Rule: finding.Rule, Severity: 4, Title: finding.Title,
						Description: fmt.Sprintf("%s (%s)", finding.Detail, assetRef),
						AssetRef:    assetRef, Algorithm: finding.Algorithm,
						MigrationProfile: finding.Profile,
					})
				}
			}
			newLine++
		case '-':
			if oldRemaining <= 0 {
				inHunk = false
				i--
				continue
			}
			oldRemaining--
		case ' ':
			if oldRemaining <= 0 || newRemaining <= 0 {
				inHunk = false
				i--
				continue
			}
			oldRemaining--
			newRemaining--
			newLine++
		default:
			inHunk = false
			i--
		}
	}
	if !sawHeader {
		return result, errors.New("Git diff must contain unified diff file headers")
	}
	if result.Files == 0 {
		return result, errors.New("Git diff contains no changed files")
	}
	return result, nil
}

func gitDiffCommentBody(provider, repository, changeID, title string, result gitDiffResult) string {
	var b strings.Builder
	b.WriteString("## Janus CryptoBOM PR crypto review\n\n")
	change := provider
	if repository != "" {
		change += " " + repository
	}
	if changeID != "" {
		change += "#" + changeID
	}
	if title != "" {
		change += " — " + title
	}
	b.WriteString("**" + change + "**\n\n")
	fmt.Fprintf(&b, "Reviewed %d changed file(s); found %d crypto finding(s).\n", result.Files, len(result.Findings))
	if len(result.Findings) > 0 {
		b.WriteString("\n")
		limit := len(result.Findings)
		if limit > gitDiffCommentMaxItems {
			limit = gitDiffCommentMaxItems
		}
		for _, finding := range result.Findings[:limit] {
			fmt.Fprintf(&b, "- `%s` at `%s` — `%s`\n", finding.Rule, strings.ReplaceAll(finding.AssetRef, "`", "'"), finding.Algorithm)
		}
		if len(result.Findings) > limit {
			fmt.Fprintf(&b, "- …and %d more finding(s).\n", len(result.Findings)-limit)
		}
	}
	return b.String()
}

// importGitDiff handles POST /api/imports/git-diff: parses a unified Git/PR
// diff, scans added lines for introduced crypto weaknesses, ingests synthetic
// file components/findings and returns a PR-ready review comment body.
func (a *API) importGitDiff(w http.ResponseWriter, r *http.Request) {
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
		hostUUID = importGitDiffSourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	if provider == "" {
		provider = "generic"
	}
	if !gitDiffProviderRE.MatchString(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provider must be 1-32 lowercase alphanumeric, underscore or hyphen characters"})
		return
	}
	repository := strings.TrimSpace(r.URL.Query().Get("repository"))
	if repository != "" {
		cleanRepo, ok := sanitizeImportLabel(repository)
		if !ok || len(cleanRepo) > 128 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "repository must be 1-128 printable characters without control characters"})
			return
		}
		repository = cleanRepo
	}
	changeID := strings.TrimSpace(r.URL.Query().Get("change_id"))
	if changeID != "" {
		cleanChange, ok := sanitizeImportLabel(changeID)
		if !ok || len(cleanChange) > 64 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "change_id must be 1-64 printable characters without control characters"})
			return
		}
		changeID = cleanChange
	}
	title := strings.TrimSpace(r.URL.Query().Get("title"))
	if title != "" {
		for _, r := range title {
			if r < 0x20 || r == 0x7f {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "title must not contain control characters"})
				return
			}
		}
		if len(title) > 200 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "title must be at most 200 characters"})
			return
		}
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" && repository != "" {
			hostname = repository
		}
		if hostname == "" {
			hostname = "git-diff-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else if repository != "" && len(hostname) == len(repository) {
			hostname = "git-diff-import"
		} else {
			hostname = "git-diff-import"
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, gitDiffImportMaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, err)
		return
	}
	diffText := string(raw)
	if strings.TrimSpace(diffText) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Git diff is empty"})
		return
	}
	changeKey := repository
	if changeKey == "" {
		changeKey = source
	}
	if changeKey == "" {
		changeKey = hostUUID
	}
	scan, err := parseAndScanGitDiff(diffText, changeKey)
	if err != nil {
		if errors.Is(err, errGitDiffTooManyFiles) || errors.Is(err, errGitDiffTooManyLines) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sort.SliceStable(scan.Findings, func(i, j int) bool {
		if scan.Findings[i].Rule != scan.Findings[j].Rule {
			return scan.Findings[i].Rule < scan.Findings[j].Rule
		}
		if scan.Findings[i].AssetRef != scan.Findings[j].AssetRef {
			return scan.Findings[i].AssetRef < scan.Findings[j].AssetRef
		}
		return scan.Findings[i].Algorithm < scan.Findings[j].Algorithm
	})
	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "git", OsVersion: "diff",
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "git-diff-import",
		Capabilities: []string{"git-diff-import"},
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
	ruleCounts := map[string]int{}
	for _, finding := range scan.Findings {
		ruleCounts[finding.Rule]++
		payload.Findings = append(payload.Findings, &pb.CryptoFinding{
			FindingId: gitDiffIssueID(hostUUID, finding), Severity: finding.Severity,
			Title: finding.Title, Description: finding.Description,
			AssetRef: finding.AssetRef, Algorithm: finding.Algorithm,
			PolicyRuleId: finding.Rule, MigrationProfile: finding.MigrationProfile,
		})
	}
	if a.engine != nil {
		a.engine.AssessWithProfile(payload, a.activeProfileForTenant(r.Context()))
	}
	if err := a.store.InsertTelemetry(r.Context(), payload); err != nil {
		writeError(w, err)
		return
	}
	commentBody := gitDiffCommentBody(provider, repository, changeID, title, scan)
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "GIT_DIFF_IMPORT",
		Details: fmt.Sprintf(
			"tenant=%s host_uuid=%s source=%s provider=%s repository=%s change_id=%s files=%d components=%d weak_settings=%d findings=%d truncated=%t",
			tenant, hostUUID, source, provider, repository, changeID, scan.Files, len(scan.Components),
			scan.WeakSettings, len(payload.Findings), scan.FindingsTruncated),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":             "imported",
		"tenant_id":          tenant,
		"host_uuid":          hostUUID,
		"hostname":           hostname,
		"format":             "git-diff",
		"provider":           provider,
		"repository":         repository,
		"change_id":          changeID,
		"title":              title,
		"files":              scan.Files,
		"components":         len(scan.Components),
		"weak_settings":      scan.WeakSettings,
		"findings":           len(payload.Findings),
		"findings_truncated": scan.FindingsTruncated,
		"rules":              ruleCounts,
		"comment_body":       commentBody,
	})
}
