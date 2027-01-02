package crisis

import (
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeTrafficBlocksCanonicalizesDefaultsAndOrder(t *testing.T) {
	raw := []TrafficBlock{
		{CIDR: "203.0.113.9/32", Direction: "inbound", Protocol: "tcp", Port: 443},
		{CIDR: " 203.0.113.9 ", Direction: "", Protocol: "", Port: 0},
		{CIDR: "2001:db8::1/128", Direction: "OUTBOUND", Protocol: "udp", Port: 53},
		{CIDR: "198.51.100.77/24"},
		{CIDR: "203.0.113.9/32", Direction: "inbound", Protocol: "tcp", Port: 443},
	}
	got, err := NormalizeTrafficBlocks(raw)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	want := []TrafficBlock{
		{CIDR: "198.51.100.0/24", Direction: "both", Protocol: "any", Port: 0},
		{CIDR: "2001:db8::1/128", Direction: "outbound", Protocol: "udp", Port: 53},
		{CIDR: "203.0.113.9/32", Direction: "both", Protocol: "any", Port: 0},
		{CIDR: "203.0.113.9/32", Direction: "inbound", Protocol: "tcp", Port: 443},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized = %+v, want %+v", got, want)
	}
	if empty, err := NormalizeTrafficBlocks(nil); err != nil || len(empty) != 0 {
		t.Fatalf("empty normalize = %+v err=%v", empty, err)
	}
}

func TestNormalizeTrafficBlocksRejectsUnsafeAndInvalidRules(t *testing.T) {
	cases := []struct {
		name string
		rule TrafficBlock
		want string
	}{
		{"empty cidr", TrafficBlock{}, "cidr is required"},
		{"bad cidr", TrafficBlock{CIDR: "not-an-ip"}, "not a valid IP"},
		{"bad prefix", TrafficBlock{CIDR: "203.0.113.7/99"}, "not a valid IP prefix"},
		{"too broad v4", TrafficBlock{CIDR: "10.0.0.0/7"}, "too broad"},
		{"too broad default v4", TrafficBlock{CIDR: "0.0.0.0/0"}, "too broad"},
		{"too broad v6", TrafficBlock{CIDR: "2001:db8::/15"}, "too broad"},
		{"unspecified v4", TrafficBlock{CIDR: "0.0.0.0/8"}, "unspecified"},
		{"loopback v4", TrafficBlock{CIDR: "127.0.0.1"}, "loopback"},
		{"loopback v6", TrafficBlock{CIDR: "::1"}, "loopback"},
		{"link local v4", TrafficBlock{CIDR: "169.254.169.254"}, "link-local"},
		{"link local v6", TrafficBlock{CIDR: "fe80::1"}, "link-local"},
		{"multicast v4", TrafficBlock{CIDR: "224.0.0.1"}, "multicast"},
		{"multicast v6", TrafficBlock{CIDR: "ff02::1"}, "multicast"},
		{"mapped v6", TrafficBlock{CIDR: "::ffff:203.0.113.7/128"}, "IPv4-mapped"},
		{"control char", TrafficBlock{CIDR: "203.0.113.\n7"}, "control character"},
		{"bad direction", TrafficBlock{CIDR: "203.0.113.7", Direction: "sideways"}, "direction must be"},
		{"bad protocol", TrafficBlock{CIDR: "203.0.113.7", Protocol: "icmp"}, "protocol must be"},
		{"port with any", TrafficBlock{CIDR: "203.0.113.7", Port: 443}, "port requires protocol"},
		{"port too high", TrafficBlock{CIDR: "203.0.113.7", Protocol: "tcp", Port: 70000}, "port must be"},
		{"port negative", TrafficBlock{CIDR: "203.0.113.7", Protocol: "tcp", Port: -1}, "port must be"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeTrafficBlocks([]TrafficBlock{tc.rule}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
	many := make([]TrafficBlock, MaxTrafficBlocks+1)
	for i := range many {
		many[i] = TrafficBlock{CIDR: "203.0.113.7"}
	}
	if _, err := NormalizeTrafficBlocks(many); err == nil || !strings.Contains(err.Error(), "at most 64") {
		t.Fatalf("too many err = %v", err)
	}
}

func TestTrafficPolicyVersionDeterministic(t *testing.T) {
	if got := TrafficPolicyVersion(nil); got != TrafficPolicyNone {
		t.Fatalf("empty version = %q", got)
	}
	a := []TrafficBlock{{CIDR: "203.0.113.9/32", Direction: "inbound", Protocol: "tcp", Port: 443}}
	b := []TrafficBlock{{CIDR: "203.0.113.9", Direction: "inbound", Protocol: "tcp", Port: 443}}
	ca := TrafficPolicyVersion(a)
	cb := TrafficPolicyVersion(b)
	if ca != cb || !strings.HasPrefix(ca, "crisis-traffic-") || len(ca) != len("crisis-traffic-")+16 || ca == TrafficPolicyNone {
		t.Fatalf("versions = %q / %q", ca, cb)
	}
	c := []TrafficBlock{{CIDR: "203.0.113.9/32", Direction: "outbound", Protocol: "tcp", Port: 443}}
	if TrafficPolicyVersion(c) == ca {
		t.Fatal("version did not change when rule changed")
	}
	if got := TrafficPolicyVersion([]TrafficBlock{{CIDR: "bad"}}); got != TrafficPolicyNone {
		t.Fatalf("invalid version = %q", got)
	}
}
