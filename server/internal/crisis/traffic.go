package crisis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const (
	// MaxTrafficBlocks bounds the number of operator-defined firewall rules on
	// one crisis plan.
	MaxTrafficBlocks = 64
	// TrafficPolicyNone is the deterministic agent-facing policy version sent
	// when no active crisis containment plan defines traffic block rules.
	TrafficPolicyNone = "crisis-traffic-none"
)

// TrafficBlock is one operator-defined firewall block rule attached to a
// crisis plan. Rules take effect on tenant agents only while the plan's
// containment policy is active and the plan is not resolved.
type TrafficBlock struct {
	CIDR      string `json:"cidr"`
	Direction string `json:"direction"`
	Protocol  string `json:"protocol"`
	Port      int    `json:"port,omitempty"`
}

// NormalizeTrafficBlocks validates, canonicalizes, deduplicates and sorts
// traffic block rules. Defaults: direction=both, protocol=any, port=0 (all).
// Over-broad (less specific than /8 IPv4 or /16 IPv6), loopback, link-local,
// multicast, unspecified and IPv4-mapped IPv6 ranges are rejected to avoid
// accidental self-lockout.
func NormalizeTrafficBlocks(raw []TrafficBlock) ([]TrafficBlock, error) {
	if len(raw) > MaxTrafficBlocks {
		return nil, fmt.Errorf("at most %d traffic block rules are allowed", MaxTrafficBlocks)
	}
	out := make([]TrafficBlock, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for i, rule := range raw {
		cidr, err := normalizeTrafficCIDR(rule.CIDR)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		direction := strings.ToLower(strings.TrimSpace(rule.Direction))
		if direction == "" {
			direction = "both"
		}
		if direction != "inbound" && direction != "outbound" && direction != "both" {
			return nil, fmt.Errorf("rule %d: direction must be inbound, outbound or both", i+1)
		}
		protocol := strings.ToLower(strings.TrimSpace(rule.Protocol))
		if protocol == "" {
			protocol = "any"
		}
		if protocol != "any" && protocol != "tcp" && protocol != "udp" {
			return nil, fmt.Errorf("rule %d: protocol must be any, tcp or udp", i+1)
		}
		if rule.Port < 0 || rule.Port > 65535 {
			return nil, fmt.Errorf("rule %d: port must be between 1 and 65535", i+1)
		}
		if rule.Port != 0 && protocol == "any" {
			return nil, fmt.Errorf("rule %d: port requires protocol tcp or udp", i+1)
		}
		normalized := TrafficBlock{CIDR: cidr, Direction: direction, Protocol: protocol, Port: rule.Port}
		key := fmt.Sprintf("%s|%s|%s|%d", normalized.CIDR, normalized.Direction, normalized.Protocol, normalized.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, normalized)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CIDR != out[j].CIDR {
			return out[i].CIDR < out[j].CIDR
		}
		if out[i].Direction != out[j].Direction {
			return out[i].Direction < out[j].Direction
		}
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].Port < out[j].Port
	})
	return out, nil
}

func normalizeTrafficCIDR(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", fmt.Errorf("cidr is required")
	}
	if len(value) > 64 {
		return "", fmt.Errorf("cidr exceeds 64 characters")
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("cidr contains a control character")
		}
	}
	var prefix netip.Prefix
	if strings.Contains(value, "/") {
		parsed, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("cidr %q is not a valid IP prefix", value)
		}
		prefix = parsed
	} else {
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return "", fmt.Errorf("cidr %q is not a valid IP address or prefix", value)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	addr := prefix.Addr()
	if addr.Is4In6() {
		return "", fmt.Errorf("IPv4-mapped IPv6 addresses are not supported")
	}
	bits := prefix.Bits()
	maxBits := addr.BitLen()
	minBits := 16
	if addr.Is4() {
		minBits = 8
	}
	if bits < 0 || bits > maxBits {
		return "", fmt.Errorf("cidr prefix length must be between %d and %d", minBits, maxBits)
	}
	if bits < minBits {
		return "", fmt.Errorf("cidr is too broad; minimum prefix is /8 for IPv4 and /16 for IPv6")
	}
	masked := prefix.Masked()
	network := masked.Addr()
	if network.IsUnspecified() || network.IsLoopback() || network.IsMulticast() ||
		network.IsLinkLocalUnicast() || network.IsLinkLocalMulticast() {
		return "", fmt.Errorf("cidr %q targets an unspecified, loopback, link-local or multicast range", value)
	}
	return masked.String(), nil
}

// TrafficPolicyVersion returns a deterministic version identifier for the
// normalized traffic block set. Empty rule sets map to TrafficPolicyNone.
func TrafficPolicyVersion(rules []TrafficBlock) string {
	if len(rules) == 0 {
		return TrafficPolicyNone
	}
	normalized, err := NormalizeTrafficBlocks(rules)
	if err != nil || len(normalized) == 0 {
		return TrafficPolicyNone
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return TrafficPolicyNone
	}
	sum := sha256.Sum256(raw)
	return "crisis-traffic-" + hex.EncodeToString(sum[:8])
}
