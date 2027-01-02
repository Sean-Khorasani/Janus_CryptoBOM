package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	kubernetesImportMaxBytes   = 8 << 20
	kubernetesImportMaxObjects = 1000
)

func importKubernetesSourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-k8s:" + source))
	return "k8s-" + hex.EncodeToString(sum[:6])
}

type k8sImportIssue struct {
	Rule        string
	Severity    int32
	Title       string
	Description string
	AssetRef    string
	Algorithm   string
}

type k8sImportResult struct {
	Resources    int
	Components   []*pb.CbomComponent
	Issues       []k8sImportIssue
	WeakSettings int
}

func normalizeYAMLValue(v any) any {
	switch value := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))
		for k, item := range value {
			out[k] = normalizeYAMLValue(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(value))
		for k, item := range value {
			out[fmt.Sprint(k)] = normalizeYAMLValue(item)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = normalizeYAMLValue(item)
		}
		return out
	default:
		return v
	}
}

func k8sMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func k8sString(v any) string {
	switch value := v.(type) {
	case string:
		return strings.TrimSpace(value)
	case fmt.Stringer:
		return strings.TrimSpace(value.String())
	case int:
		return fmt.Sprintf("%d", value)
	case int64:
		return fmt.Sprintf("%d", value)
	case float64:
		if value == float64(int64(value)) {
			return fmt.Sprintf("%d", int64(value))
		}
		return fmt.Sprintf("%v", value)
	case bool:
		if value {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func k8sStringMap(v any) map[string]string {
	m := k8sMap(v)
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for key, value := range m {
		out[key] = k8sString(value)
	}
	return out
}

func k8sStringSlice(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s := k8sString(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func k8sObjectNamespace(m map[string]any) string {
	ns := "default"
	if meta := k8sMap(m["metadata"]); meta != nil {
		if value := k8sString(meta["namespace"]); value != "" {
			ns = value
		}
	}
	return ns
}

func k8sObjectName(m map[string]any) string {
	if meta := k8sMap(m["metadata"]); meta != nil {
		return k8sString(meta["name"])
	}
	return ""
}

func k8sObjectAnnotations(m map[string]any) map[string]string {
	if meta := k8sMap(m["metadata"]); meta != nil {
		return k8sStringMap(meta["annotations"])
	}
	return nil
}

func k8sObjectRef(kind, namespace, name string) string {
	return fmt.Sprintf("k8s:%s/%s/%s", kind, namespace, name)
}

var (
	k8sTokenSplitPattern = regexp.MustCompile(`[\s,;:|"'\[\]\(\)]+`)
	k8sConfigLinePattern = regexp.MustCompile(`(?i)\b(ssl_protocols|sslprotocols|tls_protocols|ssl_protocol|tls_min_version|min_tls_version|tls_version_min|ssl_ciphers|tls_ciphers|ciphers|cipher_list|ssloptions)\b`)
)

// k8sWeakProtocolVersions extracts weak TLS/SSL protocol tokens from a value.
// hintKey lets short versions such as "1.0" be treated as protocol versions
// only when the enclosing setting name mentions TLS/SSL/protocol.
func k8sWeakProtocolVersions(value, hintKey string) []string {
	lowerHint := strings.ToLower(hintKey)
	versionHint := strings.Contains(lowerHint, "tls") || strings.Contains(lowerHint, "ssl") ||
		strings.Contains(lowerHint, "protocol") || strings.Contains(lowerHint, "version")
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return nil
	}
	found := map[string]string{}
	if versionHint {
		for _, short := range []string{"1.0", "1.1", "1"} {
			if lower == short || strings.HasPrefix(lower, short) && (len(lower) == len(short) || lower[len(short)] == ' ' || lower[len(short)] == ',') {
				if short == "1" {
					found["TLSv1.0"] = "TLSv1.0"
				} else {
					found["TLSv"+short] = "TLSv" + short
				}
			}
		}
	}
	for _, token := range k8sTokenSplitPattern.Split(lower, -1) {
		token = strings.Trim(token, `=:"'`)
		if token == "" {
			continue
		}
		switch token {
		case "tlsv1.0", "tls1.0", "tlsv1_0", "tlsv1", "versiontls10":
			found["TLSv1.0"] = "TLSv1.0"
		case "tlsv1.1", "tls1.1", "tlsv1_1", "versiontls11":
			found["TLSv1.1"] = "TLSv1.1"
		case "sslv2", "ssl2", "ssl2.0":
			found["SSLv2"] = "SSLv2"
		case "sslv3", "ssl3", "ssl3.0":
			found["SSLv3"] = "SSLv3"
		}
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for key := range found {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

var k8sWeakCipherMatchers = []struct {
	Label string
	Match func(token string) bool
}{
	{"RC4", func(t string) bool { return strings.Contains(t, "rc4") }},
	{"3DES", func(t string) bool { return strings.Contains(t, "3des") || strings.Contains(t, "tripledes") }},
	{"DES", func(t string) bool {
		return strings.HasPrefix(t, "des") || strings.HasSuffix(t, "-des") || strings.HasSuffix(t, "_des") || t == "des-cbc3-sha"
	}},
	{"NULL", func(t string) bool { return strings.Contains(t, "null") }},
	{"EXPORT", func(t string) bool { return strings.Contains(t, "export") }},
	{"MD5", func(t string) bool { return strings.Contains(t, "md5") }},
	{"anon", func(t string) bool { return strings.Contains(t, "anon") }},
}

func k8sWeakCipherTokens(value string) []string {
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return nil
	}
	found := map[string]string{}
	for _, token := range k8sTokenSplitPattern.Split(lower, -1) {
		token = strings.Trim(token, `=:"'`)
		if token == "" {
			continue
		}
		for _, weak := range k8sWeakCipherMatchers {
			if weak.Match(token) {
				found[weak.Label] = weak.Label
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for key := range found {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func k8sIssueID(hostUUID string, issue k8sImportIssue) string {
	sum := sha256.Sum256([]byte(hostUUID + "|" + issue.Rule + "|" + issue.AssetRef + "|" + issue.Algorithm))
	return "k8s-" + hex.EncodeToString(sum[:8])
}

func (r *k8sImportResult) addComponent(ref, name, kind, objectRef string) *pb.CbomComponent {
	for _, comp := range r.Components {
		if comp.BomRef == ref {
			return comp
		}
	}
	comp := &pb.CbomComponent{
		BomRef: ref, Name: name, ComponentType: strings.ToLower(kind),
		FilePath: objectRef, Language: "kubernetes", Reachable: true,
	}
	r.Components = append(r.Components, comp)
	r.Resources++
	return comp
}

func (r *k8sImportResult) addWeakAlgorithm(comp *pb.CbomComponent, token string) {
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

func (r *k8sImportResult) addIssue(comp *pb.CbomComponent, kind, namespace, name, setting string, protocol, cipher []string) {
	if comp != nil {
		for _, token := range protocol {
			r.addWeakAlgorithm(comp, token)
		}
		for _, token := range cipher {
			r.addWeakAlgorithm(comp, token)
		}
	}
	baseRef := k8sObjectRef(kind, namespace, name)
	for _, token := range protocol {
		r.WeakSettings++
		r.Issues = append(r.Issues, k8sImportIssue{
			Rule: "K8S-TLS-WEAK-PROTOCOL", Severity: 4,
			Title:       "Kubernetes workload allows weak TLS protocol",
			Description: fmt.Sprintf("%s configures %s allowing %s. Enforce TLS 1.3 with hybrid PQC key exchange.", baseRef, setting, token),
			AssetRef:    baseRef + settingSuffix(setting), Algorithm: token,
		})
	}
	for _, token := range cipher {
		r.WeakSettings++
		r.Issues = append(r.Issues, k8sImportIssue{
			Rule: "K8S-TLS-WEAK-CIPHER", Severity: 4,
			Title:       "Kubernetes workload allows weak TLS cipher",
			Description: fmt.Sprintf("%s configures %s allowing %s. Remove legacy/export/null ciphers and use TLS 1.3 AEAD suites.", baseRef, setting, token),
			AssetRef:    baseRef + settingSuffix(setting), Algorithm: token,
		})
	}
}

func settingSuffix(setting string) string {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return ""
	}
	return "#" + setting
}

func isTLSRelatedSetting(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "tls") || strings.Contains(lower, "ssl") ||
		strings.Contains(lower, "cipher") || strings.Contains(lower, "crypto")
}

func isSensitiveConfigKey(key string) bool {
	lower := strings.ToLower(key)
	for _, sensitive := range []string{"password", "passwd", "secret", "token", "private", "credential", "apikey", "api_key"} {
		if strings.Contains(lower, sensitive) {
			return true
		}
	}
	return false
}

func scanK8sConfigText(text string) (map[string][]string, map[string][]string) {
	protocols := map[string][]string{}
	ciphers := map[string][]string{}
	if strings.TrimSpace(text) == "" {
		return protocols, ciphers
	}
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		match := k8sConfigLinePattern.FindStringIndex(trimmed)
		if match == nil {
			continue
		}
		key := strings.ToLower(trimmed[match[0]:match[1]])
		rest := strings.TrimSpace(trimmed[match[1]:])
		value := strings.TrimLeft(rest, "=: \t")
		value = strings.Trim(value, `";'`)
		if value == "" {
			continue
		}
		if p := k8sWeakProtocolVersions(value, key); len(p) > 0 {
			protocols[key] = append(protocols[key], p...)
		}
		if c := k8sWeakCipherTokens(value); len(c) > 0 {
			ciphers[key] = append(ciphers[key], c...)
		}
	}
	return protocols, ciphers
}

func flattenK8sDocs(doc any, out *[]map[string]any) error {
	if doc == nil {
		return nil
	}
	doc = normalizeYAMLValue(doc)
	root, ok := doc.(map[string]any)
	if !ok {
		return fmt.Errorf("manifest document must be a Kubernetes object")
	}
	kind := k8sString(root["kind"])
	if strings.EqualFold(kind, "List") {
		items, _ := root["items"].([]any)
		for _, item := range items {
			if err := flattenK8sDocs(item, out); err != nil {
				return err
			}
		}
		return nil
	}
	if kind == "" {
		return nil
	}
	if len(*out) >= kubernetesImportMaxObjects {
		return fmt.Errorf("too many Kubernetes objects (max %d)", kubernetesImportMaxObjects)
	}
	*out = append(*out, root)
	return nil
}

func scanK8sIngress(result *k8sImportResult, obj map[string]any, kind, namespace, name string) {
	ref := k8sObjectRef(kind, namespace, name)
	comp := result.addComponent(ref, name, kind, ref)
	spec := k8sMap(obj["spec"])
	if spec != nil {
		if tlsItems, ok := spec["tls"].([]any); ok {
			for _, rawTLS := range tlsItems {
				tls := k8sMap(rawTLS)
				if tls == nil {
					continue
				}
				if secretName := k8sString(tls["secretName"]); secretName != "" {
					secretRef := fmt.Sprintf("%s#tls/%s", ref, secretName)
					result.addComponent(secretRef, secretName, "tls-secret", secretRef)
				}
			}
		}
	}
	annotations := k8sObjectAnnotations(obj)
	keys := make([]string, 0, len(annotations))
	for key := range annotations {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !isTLSRelatedSetting(key) {
			continue
		}
		value := annotations[key]
		var protocols, ciphers []string
		if strings.Contains(strings.ToLower(key), "cipher") {
			ciphers = k8sWeakCipherTokens(value)
			protocols = nil
		} else {
			protocols = k8sWeakProtocolVersions(value, key)
			ciphers = k8sWeakCipherTokens(value)
		}
		result.addIssue(comp, kind, namespace, name, "annotation:"+key, protocols, ciphers)
	}
}

func scanK8sConfigMap(result *k8sImportResult, obj map[string]any, namespace, name string) {
	kind := "ConfigMap"
	ref := k8sObjectRef(kind, namespace, name)
	data := k8sStringMap(obj["data"])
	keys := make([]string, 0, len(data))
	for key := range data {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var comp *pb.CbomComponent
	for _, key := range keys {
		if isSensitiveConfigKey(key) {
			continue
		}
		text := data[key]
		protocols, ciphers := scanK8sConfigText(text)
		if len(protocols) == 0 && len(ciphers) == 0 {
			continue
		}
		if comp == nil {
			comp = result.addComponent(ref, name, kind, ref)
		}
		settings := make([]string, 0, len(protocols)+len(ciphers))
		seen := map[string]bool{}
		for setting := range protocols {
			if !seen[setting] {
				seen[setting] = true
				settings = append(settings, setting)
			}
		}
		for setting := range ciphers {
			if !seen[setting] {
				seen[setting] = true
				settings = append(settings, setting)
			}
		}
		sort.Strings(settings)
		for _, setting := range settings {
			result.addIssue(comp, kind, namespace, name, "data:"+key+":"+setting, protocols[setting], ciphers[setting])
		}
	}
	if comp == nil {
		result.addComponent(ref, name, kind, ref)
	}
}

func scanK8sContainer(result *k8sImportResult, objectKind, namespace, objectName string, container map[string]any) {
	containerName := k8sString(container["name"])
	if containerName == "" {
		containerName = "unnamed"
	}
	ref := fmt.Sprintf("%s/container/%s", k8sObjectRef(objectKind, namespace, objectName), containerName)
	comp := result.addComponent(ref, containerName, objectKind, ref)
	// Environment variables with TLS/SSL/cipher/version related names.
	envItems, _ := container["env"].([]any)
	for _, rawEnv := range envItems {
		env := k8sMap(rawEnv)
		if env == nil {
			continue
		}
		envName := k8sString(env["name"])
		envValue := k8sString(env["value"])
		if envName == "" || envValue == "" || !isTLSRelatedSetting(envName) {
			continue
		}
		result.addIssue(comp, objectKind, namespace, objectName,
			"container:"+containerName+":env:"+envName,
			k8sWeakProtocolVersions(envValue, envName), k8sWeakCipherTokens(envValue))
	}
	// Command/args flags such as --tls-min-version=1.1 or --ssl-ciphers=RC4.
	args := append(k8sStringSlice(container["command"]), k8sStringSlice(container["args"])...)
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		key := arg
		value := ""
		if eq := strings.Index(arg, "="); eq > 0 {
			key = strings.TrimLeft(strings.TrimSpace(arg[:eq]), "-")
			value = strings.TrimSpace(arg[eq+1:])
		} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			value = strings.TrimSpace(args[i+1])
		}
		if value == "" || !isTLSRelatedSetting(key) {
			continue
		}
		result.addIssue(comp, objectKind, namespace, objectName,
			"container:"+containerName+":arg:"+key,
			k8sWeakProtocolVersions(value, key), k8sWeakCipherTokens(value))
	}
}

func scanK8sContainersInPodSpec(result *k8sImportResult, objectKind, namespace, objectName string, podSpec map[string]any) {
	if podSpec == nil {
		return
	}
	for _, field := range []string{"initContainers", "containers", "ephemeralContainers"} {
		items, _ := podSpec[field].([]any)
		for _, rawContainer := range items {
			if container := k8sMap(rawContainer); container != nil {
				scanK8sContainer(result, objectKind, namespace, objectName, container)
			}
		}
	}
}

func scanK8sWorkload(result *k8sImportResult, obj map[string]any, kind, namespace, name string) {
	spec := k8sMap(obj["spec"])
	var podSpec map[string]any
	switch kind {
	case "Pod":
		podSpec = spec
	case "CronJob":
		if spec != nil {
			if jobTemplate := k8sMap(spec["jobTemplate"]); jobTemplate != nil {
				if jobSpec := k8sMap(jobTemplate["spec"]); jobSpec != nil {
					if template := k8sMap(jobSpec["template"]); template != nil {
						podSpec = k8sMap(template["spec"])
					}
				}
			}
		}
	default:
		if spec != nil {
			if template := k8sMap(spec["template"]); template != nil {
				podSpec = k8sMap(template["spec"])
			}
		}
	}
	if podSpec == nil {
		result.addComponent(k8sObjectRef(kind, namespace, name), name, kind, k8sObjectRef(kind, namespace, name))
		return
	}
	before := len(result.Components)
	scanK8sContainersInPodSpec(result, kind, namespace, name, podSpec)
	if len(result.Components) == before {
		result.addComponent(k8sObjectRef(kind, namespace, name), name, kind, k8sObjectRef(kind, namespace, name))
	}
}

func scanKubernetesManifest(objects []map[string]any) k8sImportResult {
	result := k8sImportResult{}
	for _, obj := range objects {
		kind := k8sString(obj["kind"])
		namespace := k8sObjectNamespace(obj)
		name := k8sObjectName(obj)
		if name == "" {
			name = "unnamed"
		}
		switch {
		case strings.EqualFold(kind, "Ingress"):
			scanK8sIngress(&result, obj, "Ingress", namespace, name)
		case strings.EqualFold(kind, "ConfigMap"):
			scanK8sConfigMap(&result, obj, namespace, name)
		case kind == "Pod", kind == "Deployment", kind == "StatefulSet", kind == "DaemonSet",
			kind == "ReplicaSet", kind == "Job", kind == "CronJob":
			scanK8sWorkload(&result, obj, kind, namespace, name)
		default:
			// Secrets, Services and unrelated resources are intentionally not parsed
			// so secret material is never ingested or reflected in findings.
		}
	}
	return result
}

// importKubernetes handles POST /api/imports/kubernetes: parses YAML or JSON
// Kubernetes manifests (single or multi-document, including List) and ingests
// synthetic crypto-configuration components/findings for the caller tenant.
func (a *API) importKubernetes(w http.ResponseWriter, r *http.Request) {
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
		hostUUID = importKubernetesSourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "kubernetes-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "kubernetes-import"
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, kubernetesImportMaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "manifest is empty"})
		return
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(raw)))
	objects := []map[string]any{}
	for {
		var doc any
		decodeErr := decoder.Decode(&doc)
		if decodeErr == io.EOF {
			break
		}
		if decodeErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Kubernetes YAML/JSON manifest"})
			return
		}
		if err := flattenK8sDocs(doc, &objects); err != nil {
			if strings.Contains(err.Error(), "too many") {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	if len(objects) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "manifest contains no Kubernetes objects"})
		return
	}

	scan := scanKubernetesManifest(objects)
	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "kubernetes", OsVersion: "manifest",
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "kubernetes-import",
		Capabilities: []string{"kubernetes-import"},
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
	for _, issue := range scan.Issues {
		payload.Findings = append(payload.Findings, &pb.CryptoFinding{
			FindingId: k8sIssueID(hostUUID, issue), Severity: issue.Severity,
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
		Action:   "KUBERNETES_IMPORT",
		Details: fmt.Sprintf("tenant=%s host_uuid=%s source=%s resources=%d components=%d weak_settings=%d findings=%d",
			tenant, hostUUID, source, scan.Resources, len(scan.Components), scan.WeakSettings, len(payload.Findings)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":        "imported",
		"tenant_id":     tenant,
		"host_uuid":     hostUUID,
		"hostname":      hostname,
		"format":        "kubernetes",
		"resources":     scan.Resources,
		"components":    len(scan.Components),
		"weak_settings": scan.WeakSettings,
		"findings":      len(payload.Findings),
	})
}
