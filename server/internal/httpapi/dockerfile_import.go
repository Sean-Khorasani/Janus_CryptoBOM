package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	dockerfileImportMaxBytes        = 1 << 20
	dockerfileImportMaxInstructions = 1000
)

var errDockerfileTooManyInstructions = errors.New("too many Dockerfile instructions (max 1000)")

func importDockerfileSourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-dockerfile:" + source))
	return "docker-" + hex.EncodeToString(sum[:6])
}

type dockerfileIssue struct {
	Rule        string
	Severity    int32
	Title       string
	Description string
	AssetRef    string
	Algorithm   string
}

type dockerfileImportResult struct {
	Stages       int
	Components   []*pb.CbomComponent
	Issues       []dockerfileIssue
	WeakSettings int
}

func dockerfileIssueID(hostUUID string, issue dockerfileIssue) string {
	sum := sha256.Sum256([]byte(hostUUID + "|" + issue.Rule + "|" + issue.AssetRef + "|" + issue.Algorithm))
	return "docker-" + hex.EncodeToString(sum[:8])
}

func (r *dockerfileImportResult) addComponent(ref, name, version, filePath string) *pb.CbomComponent {
	for _, comp := range r.Components {
		if comp.BomRef == ref {
			return comp
		}
	}
	comp := &pb.CbomComponent{
		BomRef: ref, Name: name, Version: version, ComponentType: "container-image",
		FilePath: filePath, Language: "dockerfile", Reachable: true,
	}
	r.Components = append(r.Components, comp)
	return comp
}

func (r *dockerfileImportResult) addWeakAlgorithm(comp *pb.CbomComponent, token string) {
	if comp == nil || token == "" {
		return
	}
	for _, alg := range comp.Algorithms {
		if strings.EqualFold(alg.Name, token) {
			return
		}
	}
	comp.Algorithms = append(comp.Algorithms, &pb.CryptoAlgorithm{
		Name: token, Family: "tls", Status: "weak-config", Confidence: 0.9,
	})
}

func (r *dockerfileImportResult) addIssue(comp *pb.CbomComponent, issue dockerfileIssue, weakAlg string) {
	if weakAlg != "" {
		r.addWeakAlgorithm(comp, weakAlg)
	}
	r.WeakSettings++
	r.Issues = append(r.Issues, issue)
}

func parseDockerfileInstructions(raw string) ([]string, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lines := strings.Split(raw, "\n")
	out := []string{}
	var cur strings.Builder
	continuing := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !continuing && trimmed == "" {
			continue
		}
		piece := strings.TrimSpace(line)
		cont := strings.HasSuffix(piece, "\\")
		if cont {
			piece = strings.TrimSpace(strings.TrimSuffix(piece, "\\"))
		}
		if cur.Len() > 0 && piece != "" {
			cur.WriteByte(' ')
		}
		cur.WriteString(piece)
		if cont {
			continuing = true
			continue
		}
		continuing = false
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
			if len(out) > dockerfileImportMaxInstructions {
				return nil, errDockerfileTooManyInstructions
			}
		}
	}
	if continuing {
		return nil, errors.New("Dockerfile has a dangling line continuation")
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
		if len(out) > dockerfileImportMaxInstructions {
			return nil, errDockerfileTooManyInstructions
		}
	}
	return out, nil
}

func splitDockerfileInstruction(line string) (string, string) {
	line = strings.TrimSpace(line)
	idx := strings.IndexAny(line, " \t")
	if idx < 0 {
		return strings.ToUpper(line), ""
	}
	return strings.ToUpper(line[:idx]), strings.TrimSpace(line[idx+1:])
}

func splitDockerTokens(input string) []string {
	out := []string{}
	var cur strings.Builder
	var quote byte
	escaped := false
	inToken := false
	for i := 0; i < len(input); i++ {
		ch := input[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			inToken = true
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			inToken = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
				continue
			}
			cur.WriteByte(ch)
			inToken = true
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
			inToken = true
		case ' ', '\t', '\n':
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if escaped {
		cur.WriteByte('\\')
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out
}

type dockerKeyValue struct {
	Key   string
	Value string
}

func parseDockerKeyValues(rest string, allowLegacy bool) []dockerKeyValue {
	tokens := splitDockerTokens(rest)
	if len(tokens) == 0 {
		return nil
	}
	if allowLegacy && !strings.Contains(tokens[0], "=") && len(tokens) >= 2 {
		return []dockerKeyValue{{Key: tokens[0], Value: strings.Join(tokens[1:], " ")}}
	}
	out := make([]dockerKeyValue, 0, len(tokens))
	for _, tok := range tokens {
		idx := strings.IndexByte(tok, '=')
		if idx <= 0 {
			continue
		}
		out = append(out, dockerKeyValue{Key: tok[:idx], Value: tok[idx+1:]})
	}
	return out
}

func dockerTLSVerifyDisabled(key, value string) bool {
	k := strings.ToLower(strings.TrimLeft(strings.TrimSpace(key), "-"))
	v := strings.ToLower(strings.TrimSpace(value))
	off := v == "0" || v == "false" || v == "no"
	switch k {
	case "node_tls_reject_unauthorized", "pythonhttpsverify", "npm_config_strict_ssl":
		return off
	case "git_ssl_no_verify":
		return v == "1" || v == "true" || v == "yes"
	case "tls-verify", "verify-tls", "verify_ssl", "strict-ssl":
		return off
	case "skip-tls-verify", "insecure":
		return v == "" || v == "1" || v == "true" || v == "yes"
	default:
		return false
	}
}

func scanDockerSetting(result *dockerfileImportResult, comp *pb.CbomComponent, stage, source, key, value string) {
	key = strings.TrimSpace(key)
	value = strings.TrimSpace(value)
	if key == "" || isSensitiveConfigKey(key) {
		return
	}
	assetRef := comp.BomRef + "#" + source + ":" + key
	if dockerTLSVerifyDisabled(key, value) {
		result.addIssue(comp, dockerfileIssue{
			Rule: "DOCKER-TLS-VERIFY-DISABLED", Severity: 4,
			Title:       "Container TLS certificate verification is disabled",
			Description: fmt.Sprintf("Dockerfile stage %s configures %s=%s, disabling TLS certificate verification. Remove the override and trust an approved CA bundle.", stage, key, value),
			AssetRef:    assetRef, Algorithm: key,
		}, "")
		return
	}
	if !isTLSRelatedSetting(key) {
		return
	}
	for _, proto := range k8sWeakProtocolVersions(value, key) {
		result.addIssue(comp, dockerfileIssue{
			Rule: "DOCKER-TLS-WEAK-PROTOCOL", Severity: 4,
			Title:       "Container build configuration allows weak TLS protocol",
			Description: fmt.Sprintf("Dockerfile stage %s configures %s allowing %s. Enforce TLS 1.3 with hybrid PQC key exchange.", stage, key, proto),
			AssetRef:    assetRef + "#" + proto, Algorithm: proto,
		}, proto)
	}
	for _, cipher := range k8sWeakCipherTokens(value) {
		result.addIssue(comp, dockerfileIssue{
			Rule: "DOCKER-TLS-WEAK-CIPHER", Severity: 4,
			Title:       "Container build configuration allows weak TLS cipher",
			Description: fmt.Sprintf("Dockerfile stage %s configures %s allowing %s. Remove legacy/export/null ciphers and use TLS 1.3 AEAD suites.", stage, key, cipher),
			AssetRef:    assetRef + "#" + cipher, Algorithm: cipher,
		}, cipher)
	}
}

func scanDockerCommandArgs(result *dockerfileImportResult, comp *pb.CbomComponent, stage, kind, rest string) {
	args := []string{}
	trimmed := strings.TrimSpace(rest)
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &args); err != nil {
			args = splitDockerTokens(trimmed)
		}
	} else {
		args = splitDockerTokens(trimmed)
	}
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		lower := strings.ToLower(arg)
		if lower == "-k" || lower == "--insecure" || lower == "--skip-tls-verify" || lower == "--no-verify" {
			scanDockerSetting(result, comp, stage, kind+":arg", "--insecure", "true")
			continue
		}
		if lower == "--tls-verify=false" || lower == "--tls-verify=0" {
			scanDockerSetting(result, comp, stage, kind+":arg", "--tls-verify", "false")
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			continue
		}
		if idx := strings.IndexByte(arg, '='); idx > 2 {
			key := arg[2:idx]
			value := arg[idx+1:]
			scanDockerSetting(result, comp, stage, kind+":arg", key, value)
			continue
		}
		key := arg[2:]
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && (isTLSRelatedSetting(key) || dockerTLSVerifyDisabled(key, "")) {
			scanDockerSetting(result, comp, stage, kind+":arg", key, args[i+1])
			i++
		}
	}
}

func dockerfileLegacyCryptoPolicy(rest string) bool {
	lower := strings.ToLower(rest)
	if !strings.Contains(lower, "update-crypto-policies") || !strings.Contains(lower, "--set") {
		return false
	}
	for _, token := range splitDockerTokens(lower) {
		if token == "legacy" || strings.HasPrefix(token, "legacy") && !strings.Contains(token, "future") {
			return true
		}
	}
	return false
}

func scanDockerfile(instructions []string) (dockerfileImportResult, error) {
	result := dockerfileImportResult{Components: []*pb.CbomComponent{}, Issues: []dockerfileIssue{}}
	var currentComp *pb.CbomComponent
	currentStage := ""
	stages := 0
	stageNames := map[string]bool{}
	for _, line := range instructions {
		instr, rest := splitDockerfileInstruction(line)
		switch instr {
		case "FROM":
			tokens := splitDockerTokens(rest)
			if len(tokens) == 0 {
				return result, errors.New("Dockerfile FROM instruction is missing an image reference")
			}
			imageRef := tokens[0]
			stageName := fmt.Sprintf("stage-%d", stages)
			if len(tokens) >= 3 && strings.EqualFold(tokens[1], "AS") {
				stageName = tokens[2]
			}
			if stageNames[stageName] {
				return result, fmt.Errorf("duplicate Dockerfile stage name %q", stageName)
			}
			stageNames[stageName] = true
			stages++
			currentStage = stageName
			currentComp = result.addComponent("dockerfile:stage:"+stageName, stageName, imageRef, "dockerfile:FROM "+imageRef)
		case "ARG", "ENV":
			if currentComp == nil {
				if instr != "ARG" {
					return result, fmt.Errorf("Dockerfile %s appears before FROM", instr)
				}
				currentStage = "global"
				currentComp = result.addComponent("dockerfile:global", "global", "", "dockerfile:global")
			}
			for _, kv := range parseDockerKeyValues(rest, instr == "ENV") {
				scanDockerSetting(&result, currentComp, currentStage, strings.ToLower(instr), kv.Key, kv.Value)
			}
		case "ENTRYPOINT", "CMD":
			if currentComp == nil {
				return result, fmt.Errorf("Dockerfile %s appears before FROM", instr)
			}
			scanDockerCommandArgs(&result, currentComp, currentStage, strings.ToLower(instr), rest)
		case "RUN":
			if currentComp == nil {
				return result, errors.New("Dockerfile RUN appears before FROM")
			}
			if dockerfileLegacyCryptoPolicy(rest) {
				result.addIssue(currentComp, dockerfileIssue{
					Rule: "DOCKER-CRYPTO-POLICY-LEGACY", Severity: 4,
					Title:       "Container build enables legacy system crypto policy",
					Description: fmt.Sprintf("Dockerfile stage %s runs update-crypto-policies --set LEGACY. Use DEFAULT/FUTURE or an explicitly approved policy instead.", currentStage),
					AssetRef:    currentComp.BomRef + "#RUN:update-crypto-policies", Algorithm: "LEGACY-SYSTEM-CRYPTO-POLICY",
				}, "")
			}
		}
	}
	if stages == 0 {
		return result, errors.New("Dockerfile contains no FROM stage")
	}
	result.Stages = stages
	return result, nil
}

// importDockerfile handles POST /api/imports/dockerfile: parses Dockerfile
// build instructions (raw text or JSON {"dockerfile":"..."}) and ingests
// synthetic container-stage components plus deterministic weak TLS/verify/
// crypto-policy findings for the caller tenant.
func (a *API) importDockerfile(w http.ResponseWriter, r *http.Request) {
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
		hostUUID = importDockerfileSourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "dockerfile-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "dockerfile-import"
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, dockerfileImportMaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, err)
		return
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Dockerfile is empty"})
		return
	}
	dockerfileText := trimmed
	if strings.HasPrefix(trimmed, "{") {
		var bundle struct {
			Dockerfile string `json:"dockerfile"`
		}
		if err := json.Unmarshal([]byte(trimmed), &bundle); err != nil || strings.TrimSpace(bundle.Dockerfile) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON Dockerfile bundle"})
			return
		}
		dockerfileText = strings.TrimSpace(bundle.Dockerfile)
	}
	instructions, err := parseDockerfileInstructions(dockerfileText)
	if err != nil {
		if errors.Is(err, errDockerfileTooManyInstructions) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	scan, err := scanDockerfile(instructions)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "dockerfile", OsVersion: "build-config",
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "dockerfile-import",
		Capabilities: []string{"dockerfile-import"},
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
			FindingId: dockerfileIssueID(hostUUID, issue), Severity: issue.Severity,
			Title: issue.Title, Description: issue.Description,
			AssetRef: issue.AssetRef, Algorithm: issue.Algorithm,
			PolicyRuleId: issue.Rule, MigrationProfile: "enable-tls13-hybrid",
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
		Action:   "DOCKERFILE_IMPORT",
		Details: fmt.Sprintf("tenant=%s host_uuid=%s source=%s stages=%d components=%d weak_settings=%d findings=%d",
			tenant, hostUUID, source, scan.Stages, len(scan.Components), scan.WeakSettings, len(payload.Findings)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":        "imported",
		"tenant_id":     tenant,
		"host_uuid":     hostUUID,
		"hostname":      hostname,
		"format":        "dockerfile",
		"stages":        scan.Stages,
		"components":    len(scan.Components),
		"weak_settings": scan.WeakSettings,
		"findings":      len(payload.Findings),
	})
}
