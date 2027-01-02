use crate::config::AgentConfig;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const MAX_TRAFFIC_BLOCKS: usize = 64;
pub const MAX_TRAFFIC_CIDR_LEN: usize = 64;
pub const MAX_TRAFFIC_POLICY_VERSION_LEN: usize = 128;
pub const TRAFFIC_POLICY_NONE: &str = "crisis-traffic-none";
#[cfg_attr(all(not(target_os = "windows"), not(test)), allow(dead_code))]
const WINDOWS_RULE_GROUP: &str = "JanusCryptoBOM Crisis Traffic Block";
#[cfg_attr(all(not(target_os = "macos"), not(test)), allow(dead_code))]
const MACOS_PF_ANCHOR: &str = "com.apple/janus_crisis";

/// One server-defined firewall block rule for active crisis containment.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficBlockRule {
    #[serde(default)]
    pub cidr: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub port: u16,
}

/// Validate, canonicalize, deduplicate and sort traffic block rules. Mirrors
/// the server-side validation: defaults are direction=both, protocol=any,
/// port=0 (all ports); over-broad, loopback, link-local, multicast,
/// unspecified and IPv4-mapped IPv6 ranges are rejected.
pub fn normalize_traffic_blocks(
    rules: &[TrafficBlockRule],
) -> Result<Vec<TrafficBlockRule>, String> {
    if rules.len() > MAX_TRAFFIC_BLOCKS {
        return Err(format!(
            "traffic policy has more than {MAX_TRAFFIC_BLOCKS} rules"
        ));
    }
    let mut out: Vec<TrafficBlockRule> = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let (network, prefix) =
            parse_cidr(&rule.cidr).map_err(|err| format!("traffic rule {}: {err}", index + 1))?;
        let direction = rule.direction.trim().to_ascii_lowercase();
        let direction = if direction.is_empty() {
            "both".to_string()
        } else {
            direction
        };
        if !matches!(direction.as_str(), "inbound" | "outbound" | "both") {
            return Err(format!(
                "traffic rule {}: direction must be inbound, outbound or both",
                index + 1
            ));
        }
        let protocol = rule.protocol.trim().to_ascii_lowercase();
        let protocol = if protocol.is_empty() {
            "any".to_string()
        } else {
            protocol
        };
        if !matches!(protocol.as_str(), "any" | "tcp" | "udp") {
            return Err(format!(
                "traffic rule {}: protocol must be any, tcp or udp",
                index + 1
            ));
        }
        if rule.port != 0 && protocol == "any" {
            return Err(format!(
                "traffic rule {}: port requires protocol tcp or udp",
                index + 1
            ));
        }
        let normalized = TrafficBlockRule {
            cidr: format!("{network}/{prefix}"),
            direction,
            protocol,
            port: rule.port,
        };
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    out.sort_by(|a, b| {
        (&a.cidr, &a.direction, &a.protocol, a.port).cmp(&(
            &b.cidr,
            &b.direction,
            &b.protocol,
            b.port,
        ))
    });
    Ok(out)
}

fn parse_cidr(raw: &str) -> Result<(IpAddr, u8), String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("cidr is required".to_string());
    }
    if value.len() > MAX_TRAFFIC_CIDR_LEN {
        return Err("cidr exceeds 64 characters".to_string());
    }
    if value.chars().any(|c| c.is_control()) {
        return Err("cidr contains a control character".to_string());
    }
    let (ip_part, prefix_part) = match value.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (value, None),
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| format!("cidr {value:?} is not a valid IP address or prefix"))?;
    let max_bits: u8 = if ip.is_ipv4() { 32 } else { 128 };
    let min_bits: u8 = if ip.is_ipv4() { 8 } else { 16 };
    let bits = match prefix_part {
        Some(prefix) => {
            if prefix.is_empty() || prefix.len() > 3 || !prefix.chars().all(|c| c.is_ascii_digit())
            {
                return Err(format!("cidr {value:?} is not a valid IP prefix"));
            }
            prefix
                .parse::<u8>()
                .map_err(|_| format!("cidr {value:?} is not a valid IP prefix"))?
        }
        None => max_bits,
    };
    if bits < min_bits {
        return Err(
            "cidr is too broad; minimum prefix is /8 for IPv4 and /16 for IPv6".to_string(),
        );
    }
    if bits > max_bits {
        return Err(format!(
            "cidr prefix length must be between {min_bits} and {max_bits}"
        ));
    }
    if let IpAddr::V6(v6) = ip {
        let octets = v6.octets();
        if octets[..10].iter().all(|byte| *byte == 0) && octets[10] == 0xff && octets[11] == 0xff {
            return Err("IPv4-mapped IPv6 addresses are not supported".to_string());
        }
    }
    let network = mask_ip(ip, bits);
    if is_unsafe_range(network) {
        return Err(format!(
            "cidr {value:?} targets an unspecified, loopback, link-local or multicast range"
        ));
    }
    Ok((network, bits))
}

fn mask_ip(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let raw = u32::from(v4);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            IpAddr::V4(Ipv4Addr::from(raw & mask))
        }
        IpAddr::V6(v6) => {
            let raw = u128::from(v6);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            IpAddr::V6(Ipv6Addr::from(raw & mask))
        }
    }
}

fn is_unsafe_range(network: IpAddr) -> bool {
    match network {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 0
                || octets[0] == 127
                || (octets[0] == 169 && octets[1] == 254)
                || (224..=239).contains(&octets[0])
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6 == Ipv6Addr::LOCALHOST {
                return true;
            }
            let octets = v6.octets();
            if octets[0] == 0xff {
                return true;
            }
            let first_segment = u16::from_be_bytes([octets[0], octets[1]]);
            (0xfe80..=0xfebf).contains(&first_segment)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallPlan {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

/// Build a Linux nftables atomic table replacement plan. An empty rule set
/// deletes the table, cleaning up previously installed block rules.
#[cfg_attr(all(not(target_os = "linux"), not(test)), allow(dead_code))]
pub fn plan_linux_nft(rules: &[TrafficBlockRule]) -> FirewallPlan {
    let mut script = String::from("table inet janus_crisis {}\ndelete table inet janus_crisis\n");
    if !rules.is_empty() {
        script.push_str("table inet janus_crisis {\n");
        script
            .push_str("  chain input {\n    type filter hook input priority -10; policy accept;\n");
        for rule in rules {
            if rule.direction == "inbound" || rule.direction == "both" {
                script.push_str(&nft_rule(rule, true));
            }
        }
        script.push_str(
            "  }\n  chain output {\n    type filter hook output priority -10; policy accept;\n",
        );
        for rule in rules {
            if rule.direction == "outbound" || rule.direction == "both" {
                script.push_str(&nft_rule(rule, false));
            }
        }
        script.push_str("  }\n}\n");
    }
    FirewallPlan {
        program: "nft".to_string(),
        args: vec!["-f".to_string(), "-".to_string()],
        stdin: Some(script),
    }
}

#[cfg_attr(all(not(target_os = "linux"), not(test)), allow(dead_code))]
fn nft_rule(rule: &TrafficBlockRule, inbound: bool) -> String {
    let family = if rule.cidr.contains(':') { "ip6" } else { "ip" };
    let field = if inbound { "saddr" } else { "daddr" };
    let mut parts = vec![format!("{family} {field} {}", rule.cidr)];
    match rule.protocol.as_str() {
        "tcp" => {
            if rule.port > 0 {
                parts.push(format!("tcp dport {}", rule.port));
            } else {
                parts.push("meta l4proto tcp".to_string());
            }
        }
        "udp" => {
            if rule.port > 0 {
                parts.push(format!("udp dport {}", rule.port));
            } else {
                parts.push("meta l4proto udp".to_string());
            }
        }
        _ => {}
    }
    format!("    {} counter drop\n", parts.join(" "))
}

/// Build a Windows PowerShell plan that replaces all rules in the dedicated
/// firewall group. An empty rule set removes the group's rules.
#[cfg_attr(all(not(target_os = "windows"), not(test)), allow(dead_code))]
pub fn plan_windows_powershell(rules: &[TrafficBlockRule]) -> FirewallPlan {
    let mut script = format!(
        "$group = '{WINDOWS_RULE_GROUP}'\nGet-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n"
    );
    for (index, rule) in rules.iter().enumerate() {
        let directions: &[&str] = match rule.direction.as_str() {
            "inbound" => &["Inbound"],
            "outbound" => &["Outbound"],
            _ => &["Inbound", "Outbound"],
        };
        for direction in directions {
            let protocol = match rule.protocol.as_str() {
                "tcp" => "TCP",
                "udp" => "UDP",
                _ => "Any",
            };
            let port_arg = if rule.port == 0 {
                String::new()
            } else if *direction == "Inbound" {
                format!(" -LocalPort {}", rule.port)
            } else {
                format!(" -RemotePort {}", rule.port)
            };
            script.push_str(&format!(
                "New-NetFirewallRule -DisplayName 'JanusCrisis-{}-{}-{}-{}' -Group $group -Direction {} -Action Block -RemoteAddress '{}' -Protocol {}{} -Profile Any | Out-Null\n",
                index + 1,
                direction.to_ascii_lowercase(),
                rule.protocol,
                rule.port,
                direction,
                rule.cidr,
                protocol,
                port_arg
            ));
        }
    }
    FirewallPlan {
        program: "powershell".to_string(),
        args: vec![
            "-NoProfile".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-Command".to_string(),
            script,
        ],
        stdin: None,
    }
}

/// Build a macOS pf plan that replaces rules in the dedicated
/// `com.apple/janus_crisis` anchor. The default macOS `/etc/pf.conf` wildcard
/// `anchor "com.apple/*"` evaluates anchors under this namespace. An empty
/// rule set flushes the anchor without touching unrelated pf rules.
#[cfg_attr(all(not(target_os = "macos"), not(test)), allow(dead_code))]
pub fn plan_macos_pf(rules: &[TrafficBlockRule]) -> FirewallPlan {
    if rules.is_empty() {
        return FirewallPlan {
            program: "pfctl".to_string(),
            args: vec![
                "-a".to_string(),
                MACOS_PF_ANCHOR.to_string(),
                "-F".to_string(),
                "rules".to_string(),
            ],
            stdin: None,
        };
    }
    let mut script = String::from("# Managed by Janus CryptoBOM crisis traffic blocking.\n");
    for rule in rules {
        let family = if rule.cidr.contains(':') {
            "inet6"
        } else {
            "inet"
        };
        let directions: &[&str] = match rule.direction.as_str() {
            "inbound" => &["in"],
            "outbound" => &["out"],
            _ => &["in", "out"],
        };
        for direction in directions {
            let mut line = format!("block drop {direction} quick {family}");
            match rule.protocol.as_str() {
                "tcp" | "udp" => line.push_str(&format!(" proto {}", rule.protocol)),
                _ => {}
            }
            if *direction == "in" {
                line.push_str(&format!(" from {}", rule.cidr));
                if rule.port > 0 {
                    line.push_str(&format!(" to any port {}", rule.port));
                } else {
                    line.push_str(" to any");
                }
            } else {
                line.push_str(" from any");
                if rule.port > 0 {
                    line.push_str(&format!(" to {} port {}", rule.cidr, rule.port));
                } else {
                    line.push_str(&format!(" to {}", rule.cidr));
                }
            }
            script.push_str(&line);
            script.push('\n');
        }
    }
    FirewallPlan {
        program: "pfctl".to_string(),
        args: vec![
            "-a".to_string(),
            MACOS_PF_ANCHOR.to_string(),
            "-f".to_string(),
            "-".to_string(),
        ],
        stdin: Some(script),
    }
}

pub fn plan_for_current_os(rules: &[TrafficBlockRule]) -> Result<FirewallPlan, String> {
    #[cfg(target_os = "linux")]
    {
        return Ok(plan_linux_nft(rules));
    }
    #[cfg(target_os = "windows")]
    {
        return Ok(plan_windows_powershell(rules));
    }
    #[cfg(target_os = "macos")]
    {
        return Ok(plan_macos_pf(rules));
    }
    #[allow(unreachable_code)]
    Err(format!(
        "active traffic blocking is not supported on target OS {}",
        std::env::consts::OS
    ))
}

fn execute_plan(plan: &FirewallPlan) -> Result<(), String> {
    let mut command = Command::new(&plan.program);
    command
        .args(&plan.args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if plan.stdin.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to launch {}: {err}", plan.program))?;
    if let Some(input) = &plan.stdin {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input.as_bytes())
                .map_err(|err| format!("write {} stdin: {err}", plan.program))?;
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("wait for {}: {err}", plan.program))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        let detail: String = detail.chars().take(400).collect();
        if detail.is_empty() {
            return Err(format!("{} failed ({})", plan.program, output.status));
        }
        return Err(format!(
            "{} failed ({}): {detail}",
            plan.program, output.status
        ));
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct TrafficRuntimeState {
    pub applied_version: String,
    pub failed_version: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Skipped,
    Applied { rule_count: usize },
    Cleaned,
}

pub fn traffic_state_path(cache_path: &str) -> PathBuf {
    PathBuf::from(format!("{cache_path}.traffic-firewall"))
}

fn read_marker(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Reconcile the host firewall with the server-pushed traffic policy. Skips
/// unchanged versions and failed versions (so errors are not retried on every
/// config poll), cleans up rules when the effective policy becomes empty, and
/// records the applied version in a marker file next to the agent cache so
/// restarts do not re-apply identical rules.
pub fn reconcile(
    cfg: &AgentConfig,
    state: &mut TrafficRuntimeState,
) -> Result<ReconcileOutcome, String> {
    reconcile_with(cfg, state, &plan_for_current_os, &mut execute_plan)
}

pub fn reconcile_with<B, E>(
    cfg: &AgentConfig,
    state: &mut TrafficRuntimeState,
    plan_builder: &B,
    executor: &mut E,
) -> Result<ReconcileOutcome, String>
where
    B: Fn(&[TrafficBlockRule]) -> Result<FirewallPlan, String>,
    E: FnMut(&FirewallPlan) -> Result<(), String>,
{
    let desired = cfg.traffic_policy_version.trim();
    if desired.is_empty() {
        return Ok(ReconcileOutcome::Skipped);
    }
    if state.applied_version == desired || state.failed_version == desired {
        return Ok(ReconcileOutcome::Skipped);
    }
    let normalized = normalize_traffic_blocks(&cfg.traffic_blocks)?;
    let marker_path = traffic_state_path(&cfg.cache_path);
    let marker = read_marker(&marker_path);
    let cleanup = normalized.is_empty();
    if cleanup && marker.is_none() {
        state.applied_version = desired.to_string();
        state.failed_version.clear();
        return Ok(ReconcileOutcome::Skipped);
    }
    if !cleanup && marker.as_deref() == Some(desired) {
        state.applied_version = desired.to_string();
        state.failed_version.clear();
        return Ok(ReconcileOutcome::Skipped);
    }
    let plan = match plan_builder(&normalized) {
        Ok(plan) => plan,
        Err(err) => {
            state.failed_version = desired.to_string();
            return Err(err);
        }
    };
    if let Err(err) = executor(&plan) {
        state.failed_version = desired.to_string();
        return Err(err);
    }
    if cleanup {
        match fs::remove_file(&marker_path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("remove traffic firewall state: {err}")),
        }
        state.applied_version = desired.to_string();
        state.failed_version.clear();
        Ok(ReconcileOutcome::Cleaned)
    } else {
        if let Some(parent) = marker_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("create traffic firewall state dir: {err}"))?;
            }
        }
        fs::write(&marker_path, format!("{desired}\n"))
            .map_err(|err| format!("write traffic firewall state: {err}"))?;
        state.applied_version = desired.to_string();
        state.failed_version.clear();
        Ok(ReconcileOutcome::Applied {
            rule_count: normalized.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("janus-firewall-test-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&path).expect("create test dir");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn rule(cidr: &str, direction: &str, protocol: &str, port: u16) -> TrafficBlockRule {
        TrafficBlockRule {
            cidr: cidr.to_string(),
            direction: direction.to_string(),
            protocol: protocol.to_string(),
            port,
        }
    }

    #[test]
    fn normalize_traffic_blocks_canonicalizes_defaults_and_rejects_unsafe() {
        let normalized = normalize_traffic_blocks(&[
            rule("203.0.113.9/32", "inbound", "tcp", 443),
            rule("203.0.113.9", "", "", 0),
            rule("2001:db8::1", "OUTBOUND", "udp", 53),
            rule("198.51.100.77/24", "", "", 0),
            rule("203.0.113.9/32", "inbound", "tcp", 443),
        ])
        .expect("normalize");
        assert_eq!(
            normalized,
            vec![
                rule("198.51.100.0/24", "both", "any", 0),
                rule("2001:db8::1/128", "outbound", "udp", 53),
                rule("203.0.113.9/32", "both", "any", 0),
                rule("203.0.113.9/32", "inbound", "tcp", 443),
            ]
        );
        for bad in [
            rule("", "", "", 0),
            rule("not-an-ip", "", "", 0),
            rule("203.0.113.7/99", "", "", 0),
            rule("10.0.0.0/7", "", "", 0),
            rule("0.0.0.0/0", "", "", 0),
            rule("2001:db8::/15", "", "", 0),
            rule("0.0.0.0/8", "", "", 0),
            rule("127.0.0.1", "", "", 0),
            rule("::1", "", "", 0),
            rule("169.254.169.254", "", "", 0),
            rule("fe80::1", "", "", 0),
            rule("224.0.0.1", "", "", 0),
            rule("ff02::1", "", "", 0),
            rule("::ffff:203.0.113.7/128", "", "", 0),
            rule("203.0.113.7", "sideways", "", 0),
            rule("203.0.113.7", "", "icmp", 0),
            rule("203.0.113.7", "", "", 443),
        ] {
            assert!(
                normalize_traffic_blocks(std::slice::from_ref(&bad)).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(normalize_traffic_blocks(&vec![
            rule("203.0.113.7", "", "", 0);
            MAX_TRAFFIC_BLOCKS + 1
        ])
        .is_err());
    }

    #[test]
    fn linux_nft_plan_renders_atomic_replace_and_cleanup() {
        let rules = normalize_traffic_blocks(&[
            rule("203.0.113.9", "inbound", "tcp", 443),
            rule("2001:db8::1", "outbound", "udp", 53),
            rule("198.51.100.0/24", "both", "", 0),
        ])
        .expect("normalize");
        let plan = plan_linux_nft(&rules);
        assert_eq!(plan.program, "nft");
        assert_eq!(plan.args, vec!["-f", "-"]);
        let script = plan.stdin.expect("nft script");
        assert!(script.starts_with("table inet janus_crisis {}\ndelete table inet janus_crisis\n"));
        assert!(script.contains("chain input"));
        assert!(script.contains("ip saddr 203.0.113.9/32 tcp dport 443 counter drop"));
        assert!(script.contains("ip6 daddr 2001:db8::1/128 udp dport 53 counter drop"));
        assert!(script.contains("ip saddr 198.51.100.0/24 counter drop"));
        assert!(script.contains("ip daddr 198.51.100.0/24 counter drop"));

        let cleanup = plan_linux_nft(&[]);
        assert_eq!(
            cleanup.stdin.expect("cleanup script"),
            "table inet janus_crisis {}\ndelete table inet janus_crisis\n"
        );
    }

    #[test]
    fn windows_powershell_plan_replaces_group_rules_and_handles_ports() {
        let rules = normalize_traffic_blocks(&[
            rule("203.0.113.9", "inbound", "tcp", 443),
            rule("2001:db8::1", "outbound", "udp", 53),
            rule("198.51.100.0/24", "both", "", 0),
        ])
        .expect("normalize");
        let plan = plan_windows_powershell(&rules);
        assert_eq!(plan.program, "powershell");
        assert!(plan.stdin.is_none());
        let script = &plan.args[4];
        assert!(script.contains("Get-NetFirewallRule -Group $group"));
        assert!(script.contains("| Remove-NetFirewallRule"));
        assert!(script.contains(
            "-Direction Inbound -Action Block -RemoteAddress '203.0.113.9/32' -Protocol TCP -LocalPort 443"
        ));
        assert!(script.contains(
            "-Direction Outbound -Action Block -RemoteAddress '2001:db8::1/128' -Protocol UDP -RemotePort 53"
        ));
        assert!(script.contains(
            "-Direction Inbound -Action Block -RemoteAddress '198.51.100.0/24' -Protocol Any -Profile Any"
        ));
        assert!(script.contains(
            "-Direction Outbound -Action Block -RemoteAddress '198.51.100.0/24' -Protocol Any -Profile Any"
        ));
        let cleanup = plan_windows_powershell(&[]);
        let cleanup_script = &cleanup.args[4];
        assert!(cleanup_script.contains("Remove-NetFirewallRule"));
        assert!(!cleanup_script.contains("New-NetFirewallRule"));
    }

    #[test]
    fn macos_pf_plan_renders_anchor_replace_and_cleanup() {
        let rules = normalize_traffic_blocks(&[
            rule("203.0.113.9", "inbound", "tcp", 443),
            rule("2001:db8::1", "outbound", "udp", 53),
            rule("198.51.100.0/24", "both", "", 0),
        ])
        .expect("normalize");
        let plan = plan_macos_pf(&rules);
        assert_eq!(plan.program, "pfctl");
        assert_eq!(plan.args, vec!["-a", "com.apple/janus_crisis", "-f", "-"]);
        let script = plan.stdin.expect("pf rules");
        assert!(script.starts_with("# Managed by Janus CryptoBOM crisis traffic blocking.\n"));
        assert!(script
            .contains("block drop in quick inet proto tcp from 203.0.113.9/32 to any port 443\n"));
        assert!(!script.contains("block drop out quick inet proto tcp from any to 203.0.113.9/32"));
        assert!(script.contains(
            "block drop out quick inet6 proto udp from any to 2001:db8::1/128 port 53\n"
        ));
        assert!(script.contains("block drop in quick inet from 198.51.100.0/24 to any\n"));
        assert!(script.contains("block drop out quick inet from any to 198.51.100.0/24\n"));
        assert_eq!(script.matches("block drop").count(), 4);
        assert!(!script.contains("tcp from 203.0.113.9/32 to any port 53"));

        let cleanup = plan_macos_pf(&[]);
        assert_eq!(cleanup.program, "pfctl");
        assert_eq!(
            cleanup.args,
            vec!["-a", "com.apple/janus_crisis", "-F", "rules"]
        );
        assert!(cleanup.stdin.is_none());
    }

    #[test]
    fn reconcile_applies_skips_cleans_and_retries_after_failure_and_restart() {
        let dir = TestDir::new();
        let mut cfg = AgentConfig {
            cache_path: dir.0.join("agent.sqlite3").to_string_lossy().to_string(),
            traffic_policy_version: TRAFFIC_POLICY_NONE.to_string(),
            ..AgentConfig::default()
        };
        let mut state = TrafficRuntimeState::default();
        let builder = |rules: &[TrafficBlockRule]| -> Result<FirewallPlan, String> {
            Ok(plan_linux_nft(rules))
        };
        let calls = Cell::new(0usize);
        let mut execute = |_plan: &FirewallPlan| -> Result<(), String> {
            calls.set(calls.get() + 1);
            Ok(())
        };

        // Empty effective policy with no previously installed rules is a no-op.
        assert_eq!(
            reconcile_with(&cfg, &mut state, &builder, &mut execute).expect("noop"),
            ReconcileOutcome::Skipped
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(state.applied_version, TRAFFIC_POLICY_NONE);

        // Applying rules writes the marker and executes once.
        cfg.traffic_policy_version = "crisis-traffic-v1".to_string();
        cfg.traffic_blocks = vec![rule("203.0.113.9", "inbound", "tcp", 443)];
        assert_eq!(
            reconcile_with(&cfg, &mut state, &builder, &mut execute).expect("apply"),
            ReconcileOutcome::Applied { rule_count: 1 }
        );
        assert_eq!(calls.get(), 1);
        assert!(
            read_marker(&traffic_state_path(&cfg.cache_path)).as_deref()
                == Some("crisis-traffic-v1")
        );
        // Same version is skipped.
        assert_eq!(
            reconcile_with(&cfg, &mut state, &builder, &mut execute).expect("skip"),
            ReconcileOutcome::Skipped
        );
        assert_eq!(calls.get(), 1);

        // A fresh runtime state skips re-applying when the marker matches.
        let mut restarted = TrafficRuntimeState::default();
        assert_eq!(
            reconcile_with(&cfg, &mut restarted, &builder, &mut execute).expect("restart skip"),
            ReconcileOutcome::Skipped
        );
        assert_eq!(calls.get(), 1);

        // A failing update records the failed version and does not retry on the next poll.
        cfg.traffic_policy_version = "crisis-traffic-v2".to_string();
        cfg.traffic_blocks = vec![rule("198.51.100.0/24", "both", "any", 0)];
        let mut failing =
            |_plan: &FirewallPlan| -> Result<(), String> { Err("nft missing".to_string()) };
        assert!(reconcile_with(&cfg, &mut restarted, &builder, &mut failing).is_err());
        assert_eq!(restarted.failed_version, "crisis-traffic-v2");
        assert_eq!(
            reconcile_with(&cfg, &mut restarted, &builder, &mut failing).expect("skip failed"),
            ReconcileOutcome::Skipped
        );
        // A repeated call after a process restart retries the same version.
        let mut after_restart = TrafficRuntimeState::default();
        assert_eq!(
            reconcile_with(&cfg, &mut after_restart, &builder, &mut execute).expect("retry apply"),
            ReconcileOutcome::Applied { rule_count: 1 }
        );
        assert_eq!(calls.get(), 2);
        assert!(
            read_marker(&traffic_state_path(&cfg.cache_path)).as_deref()
                == Some("crisis-traffic-v2")
        );

        // Clearing the policy removes the marker and executes cleanup once.
        cfg.traffic_policy_version = TRAFFIC_POLICY_NONE.to_string();
        cfg.traffic_blocks.clear();
        let mut clear_state = TrafficRuntimeState::default();
        assert_eq!(
            reconcile_with(&cfg, &mut clear_state, &builder, &mut execute).expect("cleanup"),
            ReconcileOutcome::Cleaned
        );
        assert_eq!(calls.get(), 3);
        assert!(read_marker(&traffic_state_path(&cfg.cache_path)).is_none());
        assert_eq!(
            reconcile_with(&cfg, &mut clear_state, &builder, &mut execute).expect("skip cleanup"),
            ReconcileOutcome::Skipped
        );
        assert_eq!(calls.get(), 3);
    }
}
