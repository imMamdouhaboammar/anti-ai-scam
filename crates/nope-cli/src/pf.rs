use nope_core::PolicyConfig;
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::process::Command;

pub const PF_ANCHOR_NAME: &str = "com.nope";
pub const PF_ANCHOR_PATH: &str = "/etc/pf.anchors/com.nope";

/// Resolves blocked domains in `policy` and renders a valid macOS `pf` anchor rule file.
pub fn generate_pf_anchor(policy: &PolicyConfig) -> String {
    let mut ips: BTreeSet<IpAddr> = BTreeSet::new();
    for domain in &policy.blocked_domains {
        if let Ok(addrs) = (domain.as_str(), 443).to_socket_addrs() {
            for sock in addrs {
                ips.insert(sock.ip());
            }
        }
    }
    render_pf_rules(&policy.blocked_domains, &ips)
}

pub fn render_pf_rules(domains: &[String], ips: &BTreeSet<IpAddr>) -> String {
    let mut out = String::new();
    out.push_str("# NOPE macOS Kernel Packet Filter (pf) Anchor\n");
    out.push_str(&format!("# Blocked domains: {}\n", domains.join(", ")));

    if ips.is_empty() {
        out.push_str("# No IPs resolved at generation time.\n");
        out.push_str("table <nope_blocked> persist\n");
    } else {
        let list: Vec<String> = ips.iter().map(ToString::to_string).collect();
        out.push_str(&format!(
            "table <nope_blocked> persist {{ {} }}\n",
            list.join(", ")
        ));
    }

    out.push_str("block drop out quick proto { tcp, udp } to <nope_blocked>\n");
    out
}

pub fn apply_pf_anchor(policy: &PolicyConfig) -> Result<String, String> {
    let rules = generate_pf_anchor(policy);
    let anchor_path = Path::new(PF_ANCHOR_PATH);

    fs::write(anchor_path, &rules).map_err(|e| {
        format!(
            "failed to write {PF_ANCHOR_PATH}: {e} (re-run with: sudo nope pf apply)"
        )
    })?;

    let load = Command::new("/sbin/pfctl")
        .args(["-a", PF_ANCHOR_NAME, "-f", PF_ANCHOR_PATH])
        .output()
        .map_err(|e| format!("failed to run pfctl: {e}"))?;

    if !load.status.success() {
        let stderr = String::from_utf8_lossy(&load.stderr);
        return Err(format!("pfctl load failed: {}", stderr.trim()));
    }

    // Enable pf if not already enabled (pfctl -e exits non-zero if already enabled, which is fine)
    let _ = Command::new("/sbin/pfctl").arg("-e").output();

    Ok(format!(
        "Loaded kernel pf anchor '{PF_ANCHOR_NAME}' from {PF_ANCHOR_PATH}.\nNote: ensure /etc/pf.conf includes:\n  anchor \"{PF_ANCHOR_NAME}\"\n  load anchor \"{PF_ANCHOR_NAME}\" from \"{PF_ANCHOR_PATH}\""
    ))
}

pub fn clear_pf_anchor() -> Result<String, String> {
    let out = Command::new("/sbin/pfctl")
        .args(["-a", PF_ANCHOR_NAME, "-F", "all"])
        .output()
        .map_err(|e| format!("failed to run pfctl: {e}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "pfctl flush failed: {} (re-run with: sudo nope pf clear)",
            stderr.trim()
        ));
    }
    Ok(format!("Flushed kernel pf anchor '{PF_ANCHOR_NAME}'."))
}

pub fn status_pf_anchor() -> Result<String, String> {
    let rules = Command::new("/sbin/pfctl")
        .args(["-a", PF_ANCHOR_NAME, "-sr"])
        .output()
        .map_err(|e| format!("failed to run pfctl: {e}"))?;

    if !rules.status.success() {
        let stderr = String::from_utf8_lossy(&rules.stderr);
        return Err(format!(
            "pfctl status failed: {} (re-run with: sudo nope pf status)",
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&rules.stdout).trim().to_string();
    if stdout.is_empty() {
        Ok(format!("No active rules in pf anchor '{PF_ANCHOR_NAME}'."))
    } else {
        Ok(stdout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn renders_valid_pf_anchor_with_resolved_ips() {
        let mut ips = BTreeSet::new();
        ips.insert(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
        ips.insert(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 25)));
        let rendered = render_pf_rules(&["statsig.anthropic.com".into()], &ips);

        assert!(rendered.contains("table <nope_blocked> persist { 198.51.100.10, 203.0.113.25 }"));
        assert!(rendered.contains("block drop out quick proto { tcp, udp } to <nope_blocked>"));
    }
}
