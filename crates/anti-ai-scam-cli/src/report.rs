use anti_ai_scam_core::{Incident, IncidentStore, IpcClient, PolicyConfig};
use std::path::Path;

pub fn print_status(store: &IncidentStore, policy_path: &Path, json: bool) {
    let ui_connected = IpcClient::new(store.socket_path()).ping();
    let recent = store.read_recent_incidents(50).unwrap_or_default();
    let rules_count = store.list_rules().map(|r| r.len()).unwrap_or(0);
    let blocked = recent
        .iter()
        .filter(|i| matches!(i.decision, Some(d) if !d.is_allowed()))
        .count();

    if json {
        let out = serde_json::json!({
            "ui_connected": ui_connected,
            "socket_path": store.socket_path(),
            "policy_path": policy_path,
            "saved_rules": rules_count,
            "recent_incidents": recent.len(),
            "blocked_incidents": blocked,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return;
    }

    println!("Anti-AI Scam Status");
    println!(
        "  Swift UI Popup: {}",
        if ui_connected {
            "CONNECTED"
        } else {
            "NOT RUNNING (osascript native dialog fallback active)"
        }
    );
    println!("  Policy File:    {}", policy_path.display());
    println!("  Incidents Log:  {}", store.incidents_path().display());
    println!("  Saved Rules:    {rules_count}");
    println!(
        "  Recent Events:  {} total ({} blocked)",
        recent.len(),
        blocked
    );
}

pub fn print_report(incidents: &[Incident], json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(incidents).unwrap_or_default()
        );
        return;
    }

    if incidents.is_empty() {
        println!("No Anti-AI Scam incidents recorded yet.");
        return;
    }

    println!(
        "{:<20} {:<10} {:<7} {:<14} {:<14} TITLE",
        "TIMESTAMP", "SEVERITY", "RISK", "AGENT", "DECISION"
    );
    println!("{}", "-".repeat(96));
    for inc in incidents {
        let ts = inc.timestamp.format("%Y-%m-%d %H:%M:%S");
        let risk = inc
            .ai_assessment
            .as_ref()
            .map(|a| format!("{}/100", a.risk_score))
            .unwrap_or_else(|| "-".into());
        let decision = inc
            .decision
            .map(|d| format!("{d:?}"))
            .unwrap_or_else(|| "Pending".into());
        println!(
            "{:<20} {:<10} {:<7} {:<14} {:<14} {}",
            ts,
            inc.severity.label(),
            risk,
            inc.process.process_name,
            decision,
            inc.title
        );
    }
}

pub fn ensure_default_policy(policy_path: &Path) -> Result<PolicyConfig, String> {
    if !policy_path.exists() {
        let default = PolicyConfig::default();
        default.save(policy_path).map_err(|e| e.to_string())?;
        return Ok(default);
    }
    PolicyConfig::load_or_default(policy_path).map_err(|e| e.to_string())
}
