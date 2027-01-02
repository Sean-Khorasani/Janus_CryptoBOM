package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	kmsImportMaxBytes      = 4 << 20
	kmsImportMaxKeys       = 1000
	kmsImportKeyMigration  = "pqc-certificate-migration"
	kmsImportLifeMigration = "kms-key-lifecycle"
)

var (
	errKMSTooManyKeys = errors.New("too many KMS inventory keys (max 1000)")

	kmsProviderRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	kmsMLDSARe     = regexp.MustCompile(`(?i)ML[-_]?DSA[-_]?(44|65|87)`)
	kmsMLKEMRe     = regexp.MustCompile(`(?i)ML[-_]?KEM[-_]?(512|768|1024)`)
	kmsSLHDSARe    = regexp.MustCompile(`(?i)SLH[-_]?DSA|SPHINCS\+?`)
	kmsFalconRe    = regexp.MustCompile(`(?i)FALCON|FN[-_]?DSA`)
	kmsHMACRe      = regexp.MustCompile(`(?i)HMAC[_-]?(?:SHA)?[_-]?(\d{2,3})`)
	kmsAESBitsRe   = regexp.MustCompile(`(?i)AES[_-]?(\d{2,3})`)
	kmsRSABitsRe   = regexp.MustCompile(`(?i)RSA[A-Z0-9_-]*?(\d{3,4})(?:[^0-9]|$)`)
	kmsLegacyAlgRe = regexp.MustCompile(`(?i)(?:^|[^A-Z0-9])(3DES|TRIPLE[-_ ]?DES|DES|RC4|RC2)(?:[^A-Z0-9]|$)`)
)

func importKMSSourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-kms:" + source))
	return "kms-" + hex.EncodeToString(sum[:6])
}

type kmsImportIssue struct {
	Rule             string
	Severity         int32
	Title            string
	Description      string
	AssetRef         string
	Algorithm        string
	MigrationProfile string
}

type kmsImportResult struct {
	Keys              int
	Components        []*pb.CbomComponent
	Issues            []kmsImportIssue
	WeakSettings      int
	QuantumVulnerable int
	Providers         []string
}

type kmsKeyProfile struct {
	Name              string
	Family            string
	KeyBits           uint32
	Curve             string
	Weak              bool
	QuantumVulnerable bool
	Legacy            string
	WeakHash          string
}

func kmsIssueID(hostUUID string, issue kmsImportIssue) string {
	sum := sha256.Sum256([]byte(hostUUID + "|" + issue.Rule + "|" + issue.AssetRef + "|" + issue.Algorithm))
	return "kms-" + hex.EncodeToString(sum[:8])
}

func (r *kmsImportResult) addIssue(issue kmsImportIssue) {
	r.WeakSettings++
	if issue.Rule == "KMS-QUANTUM-VULNERABLE-KEY" {
		r.QuantumVulnerable++
	}
	r.Issues = append(r.Issues, issue)
}

func (r *kmsImportResult) addAlgorithm(comp *pb.CbomComponent, profile kmsKeyProfile) {
	if comp == nil || profile.Name == "" {
		return
	}
	for _, alg := range comp.Algorithms {
		if strings.EqualFold(alg.Name, profile.Name) {
			return
		}
	}
	status := "present"
	if profile.Weak || profile.Legacy != "" || profile.WeakHash != "" {
		status = "weak-config"
	}
	comp.Algorithms = append(comp.Algorithms, &pb.CryptoAlgorithm{
		Name: profile.Name, Family: profile.Family, Status: status,
		KeyBits: profile.KeyBits, Curve: profile.Curve,
		Confidence: 0.9, QuantumVulnerable: profile.QuantumVulnerable,
	})
}

func kmsNormalizeProvider(raw, contextLabel string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		value = "generic"
	}
	if !kmsProviderRE.MatchString(value) {
		return "", fmt.Errorf("%s provider %q must be 1-32 lowercase alphanumeric, underscore or hyphen characters", contextLabel, raw)
	}
	return value, nil
}

func parseKMSInventoryJSON(raw []byte) (string, []map[string]any, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", nil, errors.New("invalid KMS inventory JSON")
	}
	root, ok := normalizeYAMLValue(doc).(map[string]any)
	if !ok || root == nil {
		return "", nil, errors.New("KMS inventory must be a JSON object")
	}
	defaultProvider := ""
	if rawProvider := kmsFirstString(root, "provider", "cloud", "platform"); rawProvider != "" {
		normalized, err := kmsNormalizeProvider(rawProvider, "KMS inventory")
		if err != nil {
			return "", nil, err
		}
		defaultProvider = normalized
	}
	var rawKeys any
	for _, key := range []string{"keys", "Keys", "items"} {
		if value, exists := root[key]; exists {
			rawKeys = value
			break
		}
	}
	if rawKeys == nil {
		return "", nil, errors.New("KMS inventory requires a keys array")
	}
	items, ok := rawKeys.([]any)
	if !ok {
		return "", nil, errors.New("KMS inventory keys must be an array")
	}
	if len(items) > kmsImportMaxKeys {
		return "", nil, errKMSTooManyKeys
	}
	if len(items) == 0 {
		return "", nil, errors.New("KMS inventory contains no keys")
	}
	entries := make([]map[string]any, 0, len(items))
	for index, item := range items {
		obj, ok := item.(map[string]any)
		if !ok || obj == nil {
			return "", nil, fmt.Errorf("KMS inventory key %d must be an object", index+1)
		}
		entries = append(entries, obj)
	}
	return defaultProvider, entries, nil
}

func kmsFirstString(obj map[string]any, keys ...string) string {
	for _, key := range keys {
		raw, exists := obj[key]
		if !exists {
			continue
		}
		if value := strings.TrimSpace(k8sString(raw)); value != "" {
			return value
		}
	}
	return ""
}

func kmsParseBool(raw any) (bool, bool) {
	switch value := raw.(type) {
	case bool:
		return value, true
	case string:
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true", "1", "yes", "on", "enabled":
			return true, true
		case "false", "0", "no", "off", "disabled":
			return false, true
		}
	case float64:
		if value == 1 {
			return true, true
		}
		if value == 0 {
			return false, true
		}
	case int:
		if value == 1 {
			return true, true
		}
		if value == 0 {
			return false, true
		}
	case json.Number:
		if n, err := value.Int64(); err == nil {
			return kmsParseBool(float64(n))
		}
	}
	return false, false
}

func kmsLookupBool(obj map[string]any, keys ...string) (bool, bool, string, error) {
	for _, key := range keys {
		raw, exists := obj[key]
		if !exists || raw == nil {
			continue
		}
		value, ok := kmsParseBool(raw)
		if !ok {
			return false, true, key, fmt.Errorf("field %s must be a boolean", key)
		}
		return value, true, key, nil
	}
	return false, false, "", nil
}

func kmsOptionalPositiveInt(obj map[string]any, keys ...string) (int, string, error) {
	for _, key := range keys {
		raw, exists := obj[key]
		if !exists || raw == nil {
			continue
		}
		if text, ok := raw.(string); ok && strings.TrimSpace(text) == "" {
			continue
		}
		value := terraformIntValue(raw)
		if value <= 0 {
			return 0, key, fmt.Errorf("field %s must be a positive integer", key)
		}
		return value, key, nil
	}
	return 0, "", nil
}

func kmsMergedKey(obj map[string]any) map[string]any {
	merged := map[string]any{}
	for _, wrapper := range []string{"KeyMetadata", "keyMetadata", "metadata"} {
		if nested := k8sMap(obj[wrapper]); nested != nil {
			for key, value := range nested {
				merged[key] = value
			}
		}
	}
	for key, value := range obj {
		merged[key] = value
	}
	return merged
}

func kmsKeyID(obj map[string]any) string {
	return kmsFirstString(obj,
		"id", "key_id", "keyId", "KeyId", "name", "key_name", "keyName",
		"arn", "KeyArn", "key_arn", "resource_id", "resourceId", "uri", "key_uri")
}

func kmsWeakHashToken(text string) string {
	upper := strings.ToUpper(text)
	if strings.Contains(upper, "MD5") {
		return "MD5"
	}
	for _, token := range []string{"SHA1", "SHA-1", "SHA_1"} {
		if strings.Contains(upper, token) {
			return "SHA-1"
		}
	}
	return ""
}

func kmsLegacyToken(text string) string {
	match := kmsLegacyAlgRe.FindStringSubmatch(text)
	if len(match) > 1 {
		value := strings.ToUpper(strings.TrimSpace(match[1]))
		value = strings.ReplaceAll(value, " ", "-")
		value = strings.ReplaceAll(value, "_", "-")
		if value == "TRIPLE-DES" {
			return "3DES"
		}
		return value
	}
	return ""
}

func kmsCurveProfile(curveField, upper string) (name, curve string, bits uint32, weak, ok bool) {
	normalized := strings.ToUpper(strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.TrimSpace(curveField)))
	switch normalized {
	case "P192", "SECP192R1", "PRIME192V1", "NISTP192":
		return "ECDSA-P192", "P-192", 192, true, true
	case "P224", "SECP224R1", "SECP224K1", "NISTP224":
		return "ECDSA-P224", "P-224", 224, true, true
	case "P256", "SECP256R1", "PRIME256V1", "NISTP256":
		return "ECDSA-P256", "P-256", 256, false, true
	case "P384", "SECP384R1", "NISTP384":
		return "ECDSA-P384", "P-384", 384, false, true
	case "P521", "SECP521R1", "NISTP521":
		return "ECDSA-P521", "P-521", 521, false, true
	case "P256K1", "SECP256K1":
		return "ECDSA-secp256k1", "secp256k1", 256, false, true
	}
	switch {
	case strings.Contains(upper, "SECP256K1") || strings.Contains(upper, "P256K1") || strings.Contains(upper, "P-256K"):
		return "ECDSA-secp256k1", "secp256k1", 256, false, true
	case strings.Contains(upper, "SECP224") || strings.Contains(upper, "P224") || strings.Contains(upper, "P-224"):
		return "ECDSA-P224", "P-224", 224, true, true
	case strings.Contains(upper, "SECP192") || strings.Contains(upper, "P192") || strings.Contains(upper, "P-192"):
		return "ECDSA-P192", "P-192", 192, true, true
	case strings.Contains(upper, "SECP384") || strings.Contains(upper, "P384") || strings.Contains(upper, "P-384"):
		return "ECDSA-P384", "P-384", 384, false, true
	case strings.Contains(upper, "SECP521") || strings.Contains(upper, "P521") || strings.Contains(upper, "P-521"):
		return "ECDSA-P521", "P-521", 521, false, true
	case strings.Contains(upper, "P256") || strings.Contains(upper, "P-256") || strings.Contains(upper, "PRIME256V1") || strings.Contains(upper, "SECP256R1"):
		return "ECDSA-P256", "P-256", 256, false, true
	}
	return "", "", 0, false, false
}

func kmsTrimAlgorithmName(raw string) string {
	return cfnClip(strings.TrimSpace(raw), 128)
}

func classifyKMSAlgorithm(raw string, bitsField int, curveField, hashHint string) kmsKeyProfile {
	trimmed := strings.TrimSpace(raw)
	upper := strings.ToUpper(trimmed)
	combined := upper
	if hint := strings.ToUpper(strings.TrimSpace(hashHint)); hint != "" {
		combined += " " + hint
	}
	profile := kmsKeyProfile{
		WeakHash: kmsWeakHashToken(combined),
		Legacy:   kmsLegacyToken(combined),
	}
	bits := uint32(0)
	if bitsField > 0 {
		bits = uint32(bitsField)
	}

	if match := kmsMLDSARe.FindStringSubmatch(combined); len(match) > 1 {
		profile.Name = "ML-DSA-" + match[1]
		profile.Family = "asymmetric"
		profile.KeyBits = bits
		return profile
	}
	if match := kmsMLKEMRe.FindStringSubmatch(combined); len(match) > 1 {
		profile.Name = "ML-KEM-" + match[1]
		profile.Family = "asymmetric"
		profile.KeyBits = bits
		return profile
	}
	if kmsSLHDSARe.MatchString(combined) {
		profile.Name = "SLH-DSA"
		profile.Family = "asymmetric"
		profile.KeyBits = bits
		return profile
	}
	if kmsFalconRe.MatchString(combined) {
		profile.Name = "Falcon"
		profile.Family = "asymmetric"
		profile.KeyBits = bits
		return profile
	}

	if strings.Contains(upper, "HMAC") {
		profile.Family = "mac"
		if match := kmsHMACRe.FindStringSubmatch(upper); len(match) > 1 {
			hmacBits, _ := strconv.Atoi(match[1])
			profile.KeyBits = uint32(hmacBits)
			profile.Name = fmt.Sprintf("HMAC-SHA%d", hmacBits)
			profile.Weak = hmacBits > 0 && hmacBits < 256
		} else {
			profile.KeyBits = bits
			profile.Name = kmsTrimAlgorithmName(trimmed)
			if profile.WeakHash == "MD5" {
				profile.Name = "HMAC-MD5"
			}
			if bits > 0 && bits < 256 {
				profile.Weak = true
			}
		}
		return profile
	}

	if strings.Contains(upper, "SYMMETRIC") || strings.Contains(upper, "AES") || upper == "OCT" || upper == "OCT-HSM" {
		profile.Family = "symmetric"
		aesBits := uint32(0)
		if match := kmsAESBitsRe.FindStringSubmatch(upper); len(match) > 1 {
			if parsed, err := strconv.Atoi(match[1]); err == nil {
				aesBits = uint32(parsed)
			}
		}
		if aesBits == 0 && bits > 0 {
			aesBits = bits
		}
		switch {
		case strings.Contains(upper, "SYMMETRIC_DEFAULT"), strings.Contains(upper, "SYMMETRIC-DEFAULT"),
			strings.Contains(upper, "GOOGLE_SYMMETRIC_ENCRYPTION"), strings.Contains(upper, "GOOGLE-SYMMETRIC-ENCRYPTION"):
			profile.Name = "AES-256"
			profile.KeyBits = 256
		case aesBits > 0:
			profile.Name = fmt.Sprintf("AES-%d", aesBits)
			profile.KeyBits = aesBits
			profile.Weak = aesBits < 128
		case trimmed != "":
			profile.Name = kmsTrimAlgorithmName(trimmed)
		default:
			profile.Name = "AES"
		}
		return profile
	}

	if strings.Contains(upper, "RSA") {
		profile.Family = "asymmetric"
		profile.QuantumVulnerable = true
		rsaBits := uint32(0)
		if match := kmsRSABitsRe.FindStringSubmatch(upper); len(match) > 1 {
			if parsed, err := strconv.Atoi(match[1]); err == nil {
				rsaBits = uint32(parsed)
			}
		}
		if rsaBits == 0 {
			rsaBits = bits
		}
		profile.KeyBits = rsaBits
		profile.Weak = rsaBits > 0 && rsaBits < 2048
		if rsaBits > 0 {
			profile.Name = fmt.Sprintf("RSA-%d", rsaBits)
		} else {
			profile.Name = "RSA"
		}
		return profile
	}

	hasEC := strings.HasPrefix(upper, "EC") || strings.Contains(upper, "ECDSA") ||
		strings.Contains(upper, "ECDH") || strings.Contains(upper, "ECC") ||
		strings.Contains(upper, "ELLIPTIC") || strings.HasPrefix(upper, "SECP")
	if hasEC {
		profile.Family = "asymmetric"
		profile.QuantumVulnerable = true
		name, curve, curveBits, weak, ok := kmsCurveProfile(curveField, upper)
		if !ok && bits > 0 {
			curveBits = bits
			weak = bits < 256
			switch bits {
			case 192:
				name, curve = "ECDSA-P192", "P-192"
			case 224:
				name, curve = "ECDSA-P224", "P-224"
			case 256:
				name, curve = "ECDSA-P256", "P-256"
			case 384:
				name, curve = "ECDSA-P384", "P-384"
			case 521:
				name, curve = "ECDSA-P521", "P-521"
			}
		}
		if name == "" {
			if strings.Contains(upper, "ECC") {
				name = "ECC"
			} else {
				name = "ECDSA"
			}
		}
		profile.Name = name
		profile.Curve = curve
		profile.KeyBits = curveBits
		profile.Weak = weak
		return profile
	}

	switch {
	case strings.Contains(upper, "ED25519"):
		profile.Name = "Ed25519"
		profile.Family = "asymmetric"
		profile.KeyBits = 256
		profile.Curve = "Ed25519"
		profile.QuantumVulnerable = true
		return profile
	case strings.Contains(upper, "ED448"):
		profile.Name = "Ed448"
		profile.Family = "asymmetric"
		profile.KeyBits = 448
		profile.Curve = "Ed448"
		profile.QuantumVulnerable = true
		return profile
	case strings.Contains(upper, "X25519") || strings.Contains(upper, "CURVE25519"):
		profile.Name = "X25519"
		profile.Family = "asymmetric"
		profile.KeyBits = 255
		profile.Curve = "Curve25519"
		profile.QuantumVulnerable = true
		return profile
	case strings.Contains(upper, "X448") || strings.Contains(upper, "CURVE448"):
		profile.Name = "X448"
		profile.Family = "asymmetric"
		profile.KeyBits = 448
		profile.Curve = "Curve448"
		profile.QuantumVulnerable = true
		return profile
	case strings.Contains(upper, "DSA"):
		profile.Family = "asymmetric"
		profile.QuantumVulnerable = true
		profile.KeyBits = bits
		profile.Weak = bits > 0 && bits < 2048
		if bits > 0 {
			profile.Name = fmt.Sprintf("DSA-%d", bits)
		} else {
			profile.Name = "DSA"
		}
		return profile
	case strings.Contains(upper, "SM2"):
		profile.Name = "SM2"
		profile.Family = "asymmetric"
		profile.KeyBits = 256
		profile.Curve = "SM2"
		profile.QuantumVulnerable = true
		return profile
	case strings.Contains(upper, "DIFFIE") || strings.Contains(upper, "DH") && trimmed != "":
		profile.Family = "asymmetric"
		profile.QuantumVulnerable = true
		profile.KeyBits = bits
		profile.Weak = bits > 0 && bits < 2048
		profile.Name = kmsTrimAlgorithmName(trimmed)
		return profile
	}

	if profile.Legacy != "" {
		profile.Family = "symmetric"
		profile.Name = kmsTrimAlgorithmName(trimmed)
		if profile.Name == "" {
			profile.Name = profile.Legacy
		}
		return profile
	}
	profile.Family = "other"
	profile.KeyBits = bits
	profile.Name = kmsTrimAlgorithmName(trimmed)
	return profile
}

func kmsKeyIsHSM(obj map[string]any, algorithmRaw string) bool {
	upperAlg := strings.ToUpper(algorithmRaw)
	if strings.Contains(upperAlg, "HSM") || strings.Contains(upperAlg, "CLOUDHSM") {
		return true
	}
	if value, present, _, err := kmsLookupBool(obj, "hsm", "is_hsm", "isHsm", "hardware_security_module", "hardwareSecurityModule"); err == nil && present && value {
		return true
	}
	if nested := k8sMap(obj["versionTemplate"]); nested != nil {
		if value, present, _, err := kmsLookupBool(nested, "hsm", "is_hsm", "isHsm"); err == nil && present && value {
			return true
		}
		if protection := strings.ToUpper(kmsFirstString(nested, "protectionLevel", "protection_level")); strings.Contains(protection, "HSM") {
			return true
		}
	}
	protection := strings.ToUpper(kmsFirstString(obj, "protection_level", "protectionLevel", "protection", "key_store", "keyStore", "origin", "Origin"))
	return strings.Contains(protection, "HSM")
}

func kmsKeyStateInactive(obj map[string]any) bool {
	state := strings.ToLower(kmsFirstString(obj, "state", "State", "status", "Status", "lifecycle_state", "lifecycleState", "key_state", "KeyState"))
	for _, token := range []string{"disabl", "delet", "destroy", "remov", "inactive"} {
		if strings.Contains(state, token) {
			return true
		}
	}
	if enabled, present, _, err := kmsLookupBool(obj, "enabled", "Enabled", "is_enabled", "isEnabled"); err == nil && present && !enabled {
		return true
	}
	if attributes := k8sMap(obj["attributes"]); attributes != nil {
		if enabled, present, _, err := kmsLookupBool(attributes, "enabled", "Enabled"); err == nil && present && !enabled {
			return true
		}
	}
	return false
}

func scanKMSInventory(defaultProvider string, entries []map[string]any) (kmsImportResult, error) {
	result := kmsImportResult{
		Components: []*pb.CbomComponent{}, Issues: []kmsImportIssue{},
		Providers: []string{},
	}
	seen := map[string]bool{}
	seenProviders := map[string]bool{}
	for index, entry := range entries {
		obj := kmsMergedKey(entry)
		id := kmsKeyID(obj)
		if id == "" {
			return result, fmt.Errorf("KMS inventory key %d is missing an id, name or ARN", index+1)
		}
		for _, r := range id {
			if r < 0x20 || r == 0x7f {
				return result, fmt.Errorf("KMS inventory key %d id contains a control character", index+1)
			}
		}
		id = cfnClip(id, 160)
		providerRaw := kmsFirstString(obj, "provider", "cloud", "platform")
		if providerRaw == "" {
			providerRaw = defaultProvider
		}
		provider, err := kmsNormalizeProvider(providerRaw, fmt.Sprintf("KMS inventory key %s", id))
		if err != nil {
			return result, err
		}
		ref := "kms:" + provider + ":" + id
		if seen[ref] {
			continue
		}
		seen[ref] = true
		result.Keys++
		seenProviders[provider] = true

		bitsField, _, err := kmsOptionalPositiveInt(obj,
			"key_size", "keySize", "bits", "key_bits", "keyBits", "rsa_bits", "rsaBits", "key_size_bits", "keySizeBits")
		if err != nil {
			return result, fmt.Errorf("KMS inventory key %s: %w", id, err)
		}
		curveField := kmsFirstString(obj, "curve", "curve_name", "curveName", "crv", "Curve")
		algorithmRaw := kmsFirstString(obj,
			"KeySpec", "key_spec", "CustomerMasterKeySpec", "key_algorithm", "KeyAlgorithm",
			"algorithm", "key_type", "keyType", "spec", "kty")
		if algorithmRaw == "" {
			if nested := k8sMap(obj["versionTemplate"]); nested != nil {
				algorithmRaw = kmsFirstString(nested, "algorithm", "Algorithm")
			}
		}
		if algorithmRaw == "" {
			if nested := k8sMap(obj["key"]); nested != nil {
				algorithmRaw = kmsFirstString(nested, "kty", "algorithm")
				if curveField == "" {
					curveField = kmsFirstString(nested, "crv", "curve", "curve_name")
				}
			}
		}
		hashHintParts := []string{
			kmsFirstString(obj, "hash_algorithm", "hashAlgorithm", "signing_algorithm", "signingAlgorithm",
				"signature_algorithm", "signatureAlgorithm", "digest", "digest_algorithm", "digestAlgorithm"),
		}
		for _, key := range []string{"signing_algorithms", "signingAlgorithms", "signature_algorithms", "signatureAlgorithms", "hash_algorithms"} {
			if raw, ok := obj[key].([]any); ok {
				for _, item := range raw {
					if value := strings.TrimSpace(k8sString(item)); value != "" {
						hashHintParts = append(hashHintParts, value)
					}
				}
			}
		}
		hashHint := strings.Join(hashHintParts, " ")

		profile := classifyKMSAlgorithm(algorithmRaw, bitsField, curveField, hashHint)
		hsm := kmsKeyIsHSM(obj, algorithmRaw) || strings.Contains(strings.ToUpper(provider), "hsm")
		componentType := "kms-key"
		if hsm {
			componentType = "hsm-key"
		}
		comp := &pb.CbomComponent{
			BomRef: ref, Name: id, Version: provider, ComponentType: componentType,
			FilePath: "kms:" + provider, Language: "kms-inventory", Reachable: true,
		}
		if profile.Name != "" {
			result.addAlgorithm(comp, profile)
		}
		result.Components = append(result.Components, comp)

		if profile.QuantumVulnerable && profile.Name != "" {
			result.addIssue(kmsImportIssue{
				Rule: "KMS-QUANTUM-VULNERABLE-KEY", Severity: 4,
				Title: "Cloud KMS/HSM key uses a classical algorithm",
				Description: fmt.Sprintf(
					"KMS/HSM key %s (%s) uses classical algorithm %s. Plan migration to ML-KEM/ML-DSA/SLH-DSA and rotate affected material.",
					ref, provider, profile.Name),
				AssetRef: ref, Algorithm: profile.Name, MigrationProfile: kmsImportKeyMigration,
			})
		}
		if profile.Weak && profile.Name != "" {
			result.addIssue(kmsImportIssue{
				Rule: "KMS-WEAK-KEY-SIZE", Severity: 4,
				Title: "Cloud KMS/HSM key uses an undersized key",
				Description: fmt.Sprintf(
					"KMS/HSM key %s (%s) uses %s (%d bits), below modern minimums (>=2048-bit RSA, >=256-bit ECC, >=256-bit HMAC). Use a stronger key or migrate to PQC.",
					ref, provider, profile.Name, profile.KeyBits),
				AssetRef: ref, Algorithm: profile.Name, MigrationProfile: kmsImportKeyMigration,
			})
		}
		if profile.Legacy != "" {
			result.addIssue(kmsImportIssue{
				Rule: "KMS-LEGACY-ALGORITHM", Severity: 4,
				Title: "Cloud KMS/HSM key uses a legacy algorithm",
				Description: fmt.Sprintf(
					"KMS/HSM key %s (%s) uses legacy algorithm %s. Replace it with AES-256/HMAC-SHA-256 or PQC algorithms.",
					ref, provider, profile.Legacy),
				AssetRef: ref, Algorithm: profile.Name, MigrationProfile: kmsImportKeyMigration,
			})
		}
		if profile.WeakHash != "" {
			result.addIssue(kmsImportIssue{
				Rule: "KMS-WEAK-SIGNATURE-HASH", Severity: 4,
				Title: "Cloud KMS/HSM key uses a weak signature hash",
				Description: fmt.Sprintf(
					"KMS/HSM key %s (%s) uses weak hash %s. Use SHA-256+ and plan ML-DSA/SLH-DSA signatures.",
					ref, provider, profile.WeakHash),
				AssetRef: ref, Algorithm: profile.WeakHash, MigrationProfile: kmsImportKeyMigration,
			})
		}

		rotationEnabled, rotationPresent, _, err := kmsLookupBool(obj,
			"rotation_enabled", "rotationEnabled", "automatic_rotation", "automaticRotation",
			"auto_rotate", "autoRotate", "enable_rotation", "enableRotation",
			"key_rotation_enabled", "keyRotationEnabled")
		if err != nil {
			return result, fmt.Errorf("KMS inventory key %s: %w", id, err)
		}
		if !rotationPresent {
			if nested := k8sMap(obj["rotation"]); nested != nil {
				value, present, field, nerr := kmsLookupBool(nested,
					"enabled", "automatic", "auto_rotate", "autoRotate", "rotation_enabled", "rotationEnabled")
				if nerr != nil {
					return result, fmt.Errorf("KMS inventory key %s: field rotation.%s must be a boolean", id, field)
				}
				if present {
					rotationEnabled, rotationPresent = value, true
				}
			}
		}
		if !rotationPresent {
			for _, field := range []string{"rotationPeriod", "rotation_period"} {
				if raw, exists := obj[field]; exists && raw != nil {
					rotationPresent = true
					value := strings.TrimSpace(k8sString(raw))
					rotationEnabled = value != "" && value != "0" && value != "0s"
					break
				}
			}
		}

		deletionProtected, deletionPresent, _, err := kmsLookupBool(obj,
			"deletion_protection", "deletionProtection", "deletion_protection_enabled",
			"deletionProtectionEnabled", "protected_from_deletion", "protectedFromDeletion",
			"soft_delete_enabled", "softDeleteEnabled", "enable_soft_delete", "enableSoftDelete")
		if err != nil {
			return result, fmt.Errorf("KMS inventory key %s: %w", id, err)
		}

		inactive := kmsKeyStateInactive(obj)
		if rotationPresent && !rotationEnabled && !inactive {
			result.addIssue(kmsImportIssue{
				Rule: "KMS-ROTATION-DISABLED", Severity: 3,
				Title: "Cloud KMS/HSM key rotation is disabled",
				Description: fmt.Sprintf(
					"KMS/HSM key %s (%s) has rotation disabled. Enable automatic rotation or rotate keys on a defined schedule.",
					ref, provider),
				AssetRef: ref + "#rotation", Algorithm: "rotation", MigrationProfile: kmsImportLifeMigration,
			})
		}
		if deletionPresent && !deletionProtected && !inactive {
			result.addIssue(kmsImportIssue{
				Rule: "KMS-DELETION-PROTECTION-DISABLED", Severity: 3,
				Title: "Cloud KMS/HSM key deletion protection is disabled",
				Description: fmt.Sprintf(
					"KMS/HSM key %s (%s) has deletion protection disabled. Enable deletion protection to prevent accidental key destruction.",
					ref, provider),
				AssetRef: ref + "#deletion-protection", Algorithm: "deletion-protection", MigrationProfile: kmsImportLifeMigration,
			})
		}
	}
	for provider := range seenProviders {
		result.Providers = append(result.Providers, provider)
	}
	sort.Strings(result.Providers)
	return result, nil
}

// importKMS handles POST /api/imports/kms: parses a normalized cloud
// KMS/HSM key inventory JSON document and ingests synthetic key components
// and deterministic key-lifecycle/PQC findings for the caller tenant.
func (a *API) importKMS(w http.ResponseWriter, r *http.Request) {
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
		hostUUID = importKMSSourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "kms-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "kms-import"
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, kmsImportMaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, err)
		return
	}
	if strings.TrimSpace(string(raw)) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "KMS inventory is empty"})
		return
	}
	defaultProvider, entries, err := parseKMSInventoryJSON(raw)
	if err != nil {
		if errors.Is(err, errKMSTooManyKeys) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	scan, err := scanKMSInventory(defaultProvider, entries)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	providerLabel := "generic"
	switch len(scan.Providers) {
	case 0:
		providerLabel = defaultProvider
		if providerLabel == "" {
			providerLabel = "generic"
		}
	case 1:
		providerLabel = scan.Providers[0]
	default:
		providerLabel = "mixed"
	}

	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "kms", OsVersion: "inventory",
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "kms-import",
		Capabilities: []string{"kms-import"},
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
			FindingId: kmsIssueID(hostUUID, issue), Severity: issue.Severity,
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
		Action:   "KMS_IMPORT",
		Details: fmt.Sprintf(
			"tenant=%s host_uuid=%s source=%s provider=%s keys=%d components=%d weak_settings=%d quantum_vulnerable=%d findings=%d",
			tenant, hostUUID, source, providerLabel, scan.Keys, len(scan.Components), scan.WeakSettings, scan.QuantumVulnerable, len(payload.Findings)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":             "imported",
		"tenant_id":          tenant,
		"host_uuid":          hostUUID,
		"hostname":           hostname,
		"format":             "kms",
		"provider":           providerLabel,
		"providers":          scan.Providers,
		"keys":               scan.Keys,
		"components":         len(scan.Components),
		"weak_settings":      scan.WeakSettings,
		"quantum_vulnerable": scan.QuantumVulnerable,
		"findings":           len(payload.Findings),
	})
}
