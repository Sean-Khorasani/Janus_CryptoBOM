package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	cloudformationImportMaxBytes     = 4 << 20
	cloudformationImportMaxResources = 1000
	cloudformationImportMaxAssetPath = 160
	cloudformationImportTLSMigration = "enable-tls13-hybrid"
	cloudformationImportKeyMigration = "pqc-certificate-migration"
)

var errCloudFormationTooManyResources = errors.New("too many CloudFormation resources (max 1000)")

func importCloudFormationSourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-cloudformation:" + source))
	return "cfn-" + hex.EncodeToString(sum[:6])
}

type cfnImportIssue struct {
	Rule             string
	Severity         int32
	Title            string
	Description      string
	AssetRef         string
	Algorithm        string
	MigrationProfile string
}

type cfnImportResult struct {
	Resources         int
	Components        []*pb.CbomComponent
	Issues            []cfnImportIssue
	WeakSettings      int
	QuantumVulnerable int
}

func cfnClip(value string, maxRunes int) string {
	var b strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if len(runes) > maxRunes {
		out = string(runes[:maxRunes])
	}
	return out
}

func cfnIssueID(hostUUID string, issue cfnImportIssue) string {
	sum := sha256.Sum256([]byte(hostUUID + "|" + issue.Rule + "|" + issue.AssetRef + "|" + issue.Algorithm))
	return "cfn-" + hex.EncodeToString(sum[:8])
}

func (r *cfnImportResult) addComponent(ref, logicalID, resourceType string) *pb.CbomComponent {
	for _, comp := range r.Components {
		if comp.BomRef == ref {
			return comp
		}
	}
	comp := &pb.CbomComponent{
		BomRef: ref, Name: logicalID, Version: resourceType,
		ComponentType: strings.ToLower(resourceType), FilePath: ref,
		Language: "cloudformation", Reachable: true,
	}
	r.Components = append(r.Components, comp)
	return comp
}

func (r *cfnImportResult) addAlgorithm(comp *pb.CbomComponent, name, family string, weak, quantumVulnerable bool) {
	if comp == nil || name == "" {
		return
	}
	for _, alg := range comp.Algorithms {
		if strings.EqualFold(alg.Name, name) {
			return
		}
	}
	status := "present"
	if weak {
		status = "weak-config"
	}
	comp.Algorithms = append(comp.Algorithms, &pb.CryptoAlgorithm{
		Name: name, Family: family, Status: status, Confidence: 0.9,
		QuantumVulnerable: quantumVulnerable,
	})
}

func (r *cfnImportResult) addIssue(issue cfnImportIssue) {
	r.WeakSettings++
	if issue.Rule == "CFN-QUANTUM-VULNERABLE-KEY" {
		r.QuantumVulnerable++
	}
	r.Issues = append(r.Issues, issue)
}

func cfnSensitiveKey(key string) bool {
	if isSensitiveConfigKey(key) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, token := range []string{"userdata", "passphrase", "keymaterial", "secretstring", "secretbinary", "noecho", "accesskey", "privatekey"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func cfnTLSKey(key string) bool {
	if isTLSRelatedSetting(key) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, token := range []string{
		"protocol", "securitypolicy", "minversion", "keyalgorithm", "keyspec",
		"signaturealgorithm", "signingalgorithm", "hashalgorithm", "curve",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func cfnWeakProtocols(key, value string) []string {
	found := map[string]bool{}
	for _, protocol := range k8sWeakProtocolVersions(value, key) {
		found[protocol] = true
	}
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower != "" {
		for _, marker := range []struct {
			token string
			alg   string
		}{
			{"tls_1_0", "TLSv1.0"},
			{"tls_1_1", "TLSv1.1"},
			{"tlsv1_2015_03", "TLSv1.0"},
			{"tlsv1_2016_08", "TLSv1.0"},
			{"tlsv1.1_2016_08", "TLSv1.1"},
			{"tlsv1_1_2016_08", "TLSv1.1"},
			{"tls-1-0", "TLSv1.0"},
			{"tls-1-1", "TLSv1.1"},
			{"sslv2", "SSLv2"},
			{"sslv3", "SSLv3"},
		} {
			if strings.Contains(lower, marker.token) {
				found[marker.alg] = true
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for protocol := range found {
		out = append(out, protocol)
	}
	sort.Strings(out)
	return out
}

func cfnWeakCiphers(value string) []string {
	found := map[string]bool{}
	for _, cipher := range k8sWeakCipherTokens(value) {
		found[cipher] = true
	}
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower != "" {
		for _, token := range k8sTokenSplitPattern.Split(lower, -1) {
			token = strings.Trim(token, `=:"'`)
			if token == "" {
				continue
			}
			if strings.HasSuffix(token, "_sha") || strings.HasSuffix(token, "-sha") || token == "sha1" || token == "sha-1" {
				found["SHA1"] = true
			}
			if strings.Contains(token, "cbc") {
				found["CBC"] = true
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for cipher := range found {
		out = append(out, cipher)
	}
	sort.Strings(out)
	return out
}

func cfnLegacyTLSPolicy(key, value string) string {
	if !strings.Contains(strings.ToLower(key), "policy") {
		return ""
	}
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return ""
	}
	for _, legacy := range []string{
		"elbsecuritypolicy-2015-03",
		"elbsecuritypolicy-2015-05",
		"elbsecuritypolicy-2016-08",
	} {
		if strings.Contains(lower, legacy) {
			return cfnClip(value, 96)
		}
	}
	return ""
}

func cfnClassicalKey(value string) (string, bool, bool) {
	upper := strings.ToUpper(strings.TrimSpace(value))
	switch upper {
	case "RSA_1024":
		return "RSA-1024", true, true
	case "RSA_2048":
		return "RSA-2048", false, true
	case "RSA_3072":
		return "RSA-3072", false, true
	case "RSA_4096":
		return "RSA-4096", false, true
	case "ECC_NIST_P256", "EC_PRIME256V1":
		return "ECDSA-P256", false, true
	case "ECC_NIST_P384", "EC_SECP384R1":
		return "ECDSA-P384", false, true
	case "ECC_NIST_P521", "EC_SECP521R1":
		return "ECDSA-P521", false, true
	case "ECC_SECG_P256K1":
		return "ECDSA-secp256k1", false, true
	case "ED25519":
		return "Ed25519", false, true
	case "SM2":
		return "SM2", false, true
	default:
		return "", false, false
	}
}

func scanCloudFormationSetting(result *cfnImportResult, comp *pb.CbomComponent, ref, settingPath, key, value string) {
	if !cfnTLSKey(key) {
		return
	}
	setting := cfnClip(settingPath, cloudformationImportMaxAssetPath)
	if setting == "" {
		setting = cfnClip(key, cloudformationImportMaxAssetPath)
	}
	assetBase := ref + "#" + setting
	protocols := cfnWeakProtocols(key, value)
	for _, token := range protocols {
		result.addAlgorithm(comp, token, "tls", true, false)
		result.addIssue(cfnImportIssue{
			Rule: "CFN-TLS-WEAK-PROTOCOL", Severity: 4,
			Title: "CloudFormation resource allows weak TLS protocol",
			Description: fmt.Sprintf(
				"%s configures %s allowing %s. Enforce TLS 1.3 with hybrid PQC key exchange.",
				ref, setting, token),
			AssetRef: assetBase, Algorithm: token, MigrationProfile: cloudformationImportTLSMigration,
		})
	}
	ciphers := cfnWeakCiphers(value)
	for _, token := range ciphers {
		result.addAlgorithm(comp, token, "tls", true, false)
		result.addIssue(cfnImportIssue{
			Rule: "CFN-TLS-WEAK-CIPHER", Severity: 4,
			Title: "CloudFormation resource allows weak TLS cipher",
			Description: fmt.Sprintf(
				"%s configures %s allowing %s. Remove legacy/export/null ciphers and use TLS 1.3 AEAD suites.",
				ref, setting, token),
			AssetRef: assetBase, Algorithm: token, MigrationProfile: cloudformationImportTLSMigration,
		})
	}
	if legacy := cfnLegacyTLSPolicy(key, value); legacy != "" {
		result.addAlgorithm(comp, legacy, "tls", true, false)
		result.addIssue(cfnImportIssue{
			Rule: "CFN-LEGACY-TLS-POLICY", Severity: 4,
			Title: "CloudFormation resource uses legacy AWS TLS policy",
			Description: fmt.Sprintf(
				"%s uses legacy AWS TLS policy %s. Migrate to a TLS 1.3-capable policy.",
				ref, legacy),
			AssetRef: assetBase + "#" + legacy, Algorithm: legacy,
			MigrationProfile: cloudformationImportTLSMigration,
		})
	}
	lowerKey := strings.ToLower(key)
	if strings.Contains(lowerKey, "keyspec") || strings.Contains(lowerKey, "keyalgorithm") {
		name, weak, quantumVulnerable := cfnClassicalKey(value)
		if name == "" {
			return
		}
		result.addAlgorithm(comp, name, "asymmetric", weak, quantumVulnerable)
		if weak {
			result.addIssue(cfnImportIssue{
				Rule: "CFN-WEAK-KEY-SIZE", Severity: 4,
				Title: "CloudFormation resource uses an undersized crypto key",
				Description: fmt.Sprintf(
					"%s configures undersized key %s via %s. Use >=2048-bit RSA/256-bit ECC or migrate to PQC.",
					ref, name, setting),
				AssetRef: assetBase, Algorithm: name, MigrationProfile: cloudformationImportKeyMigration,
			})
		}
		if quantumVulnerable {
			result.addIssue(cfnImportIssue{
				Rule: "CFN-QUANTUM-VULNERABLE-KEY", Severity: 4,
				Title: "CloudFormation resource configures a classical public key",
				Description: fmt.Sprintf(
					"%s configures classical key %s via %s. Plan migration to PQC algorithms (ML-KEM/ML-DSA/SLH-DSA).",
					ref, name, setting),
				AssetRef: assetBase, Algorithm: name, MigrationProfile: cloudformationImportKeyMigration,
			})
		}
	}
}

func scanCloudFormationProperties(result *cfnImportResult, comp *pb.CbomComponent, ref string, properties map[string]any) {
	var walk func(path string, value any)
	walk = func(path string, value any) {
		switch typed := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(typed))
			for key := range typed {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if cfnSensitiveKey(key) {
					continue
				}
				childPath := key
				if path != "" {
					childPath = path + "." + key
				}
				child := typed[key]
				switch nested := child.(type) {
				case map[string]any:
					walk(childPath, nested)
				case []any:
					walk(childPath, nested)
				default:
					if scalar := k8sString(child); scalar != "" {
						scanCloudFormationSetting(result, comp, ref, childPath, key, scalar)
					}
				}
			}
		case []any:
			for i, item := range typed {
				itemPath := fmt.Sprintf("%s[%d]", path, i)
				switch nested := item.(type) {
				case map[string]any:
					walk(itemPath, nested)
				case []any:
					walk(itemPath, nested)
				default:
					// List items inherit the enclosing property key for TLS/cipher
					// key-name checks (for example CipherSuites entries).
					lastKey := path
					if dot := strings.LastIndex(path, "."); dot >= 0 {
						lastKey = path[dot+1:]
					}
					if bracket := strings.Index(lastKey, "["); bracket > 0 {
						lastKey = lastKey[:bracket]
					}
					if scalar := k8sString(item); scalar != "" {
						scanCloudFormationSetting(result, comp, ref, itemPath, lastKey, scalar)
					}
				}
			}
		}
	}
	walk("Properties", properties)
}

func scanCloudFormationTemplate(doc any) (cfnImportResult, error) {
	result := cfnImportResult{Components: []*pb.CbomComponent{}, Issues: []cfnImportIssue{}}
	root, ok := normalizeYAMLValue(doc).(map[string]any)
	if !ok || root == nil {
		return result, errors.New("CloudFormation template must be a mapping")
	}
	resourcesValue, exists := root["Resources"]
	if !exists || resourcesValue == nil {
		return result, errors.New("CloudFormation template is missing Resources")
	}
	resources, ok := resourcesValue.(map[string]any)
	if !ok {
		return result, errors.New("CloudFormation Resources must be a mapping")
	}
	if len(resources) == 0 {
		return result, errors.New("CloudFormation Resources must not be empty")
	}
	if len(resources) > cloudformationImportMaxResources {
		return result, errCloudFormationTooManyResources
	}
	logicalIDs := make([]string, 0, len(resources))
	for logicalID := range resources {
		logicalIDs = append(logicalIDs, logicalID)
	}
	sort.Strings(logicalIDs)
	for _, logicalID := range logicalIDs {
		if logicalID == "" || len(logicalID) > 255 {
			return result, fmt.Errorf("CloudFormation resource logical ID %q is invalid", cfnClip(logicalID, 64))
		}
		for _, ch := range logicalID {
			if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
				return result, fmt.Errorf("CloudFormation resource logical ID %q must be alphanumeric", cfnClip(logicalID, 64))
			}
		}
		entry, ok := resources[logicalID].(map[string]any)
		if !ok || entry == nil {
			return result, fmt.Errorf("CloudFormation resource %q must be a mapping", logicalID)
		}
		resourceType := k8sString(entry["Type"])
		if resourceType == "" {
			return result, fmt.Errorf("CloudFormation resource %q is missing Type", logicalID)
		}
		ref := fmt.Sprintf("cloudformation:%s:%s", resourceType, logicalID)
		comp := result.addComponent(ref, logicalID, resourceType)
		result.Resources++
		if rawProperties, ok := entry["Properties"]; ok && rawProperties != nil {
			properties, ok := rawProperties.(map[string]any)
			if !ok {
				return result, fmt.Errorf("CloudFormation resource %q Properties must be a mapping", logicalID)
			}
			scanCloudFormationProperties(&result, comp, ref, properties)
		}
	}
	return result, nil
}

// importCloudFormation handles POST /api/imports/cloudformation: parses a
// YAML or JSON CloudFormation template and ingests synthetic crypto
// configuration components/findings for the caller tenant.
func (a *API) importCloudFormation(w http.ResponseWriter, r *http.Request) {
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
		hostUUID = importCloudFormationSourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "cloudformation-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "cloudformation-import"
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, cloudformationImportMaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, err)
		return
	}
	if strings.TrimSpace(string(raw)) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "CloudFormation template is empty"})
		return
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(raw)))
	var doc any
	if err := decoder.Decode(&doc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CloudFormation YAML/JSON template"})
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CloudFormation YAML/JSON template"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "CloudFormation template must contain a single document"})
		return
	}
	scan, err := scanCloudFormationTemplate(doc)
	if err != nil {
		if errors.Is(err, errCloudFormationTooManyResources) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "cloudformation", OsVersion: "template",
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "cloudformation-import",
		Capabilities: []string{"cloudformation-import"},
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
		profile := issue.MigrationProfile
		if profile == "" {
			profile = cloudformationImportTLSMigration
		}
		payload.Findings = append(payload.Findings, &pb.CryptoFinding{
			FindingId: cfnIssueID(hostUUID, issue), Severity: issue.Severity,
			Title: issue.Title, Description: issue.Description,
			AssetRef: issue.AssetRef, Algorithm: issue.Algorithm,
			PolicyRuleId: issue.Rule, MigrationProfile: profile,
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
		Action:   "CLOUDFORMATION_IMPORT",
		Details: fmt.Sprintf("tenant=%s host_uuid=%s source=%s resources=%d components=%d weak_settings=%d quantum_vulnerable=%d findings=%d",
			tenant, hostUUID, source, scan.Resources, len(scan.Components), scan.WeakSettings, scan.QuantumVulnerable, len(payload.Findings)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":             "imported",
		"tenant_id":          tenant,
		"host_uuid":          hostUUID,
		"hostname":           hostname,
		"format":             "cloudformation",
		"resources":          scan.Resources,
		"components":         len(scan.Components),
		"weak_settings":      scan.WeakSettings,
		"quantum_vulnerable": scan.QuantumVulnerable,
		"findings":           len(payload.Findings),
	})
}
