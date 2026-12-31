use crate::ipc::IpcClient;
use crate::store::IncidentStore;
use crate::types::{Decision, Incident};
use std::process::Command;
use std::time::Duration;

/// Resolve a user decision for an incident:
/// 1. Persisted rulebook (`AlwaysAllow` / `Block`)
/// 2. Live Swift `AntiAIScamApp` over Unix socket (`~/.anti-ai-scam/ui.sock`)
/// 3. Native macOS `osascript` dialog fallback (unless `ANTI_AI_SCAM_NONINTERACTIVE=1`)
/// 4. Fail-closed `Decision::Block`
pub fn resolve_decision(store: &IncidentStore, incident: &Incident) -> Decision {
    if let Ok(Some(saved)) = store.lookup_rule(&incident.fingerprint) {
        return saved;
    }

    if let Ok(forced) = std::env::var("ANTI_AI_SCAM_DECISION") {
        return match forced.as_str() {
            "allow" | "allow_once" => Decision::AllowOnce,
            "always_allow" => Decision::AlwaysAllow,
            "kill" | "block_and_kill" => Decision::BlockAndKill,
            _ => Decision::Block,
        };
    }

    let client = IpcClient::new(store.socket_path());
    if let Ok(decision) = client.request_decision(incident, Duration::from_secs(60)) {
        if matches!(decision, Decision::AlwaysAllow) {
            let _ = store.save_rule(&incident.fingerprint, decision);
        }
        return decision;
    }

    if std::env::var("ANTI_AI_SCAM_NONINTERACTIVE").as_deref() == Ok("1") {
        return Decision::Block;
    }

    prompt_macos_osascript(incident).unwrap_or(Decision::Block)
}

fn prompt_macos_osascript(incident: &Incident) -> Option<Decision> {
    if !cfg!(target_os = "macos") {
        return None;
    }

    let pid_label = incident
        .process
        .pid
        .map(|p| format!(" (PID {p})"))
        .unwrap_or_default();

    let message = format!(
        "[{}] {}\n\nAgent: {}{}\nTarget: {}\n\n{}\n\nChoose whether to block or allow this action.",
        incident.severity.label(),
        incident.title,
        incident.process.process_name,
        pid_label,
        incident.target,
        incident.summary
    );

    let escaped = escape_applescript(&message);
    let script = format!(
        r#"button returned of (display dialog "{escaped}" with title "Anti-AI Scam — Suspicious AI Activity" buttons {{"Block & Kill", "Block", "Allow Once"}} default button "Block" with icon caution giving up after 45)"#
    );

    let output = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .ok()?;

    if !output.status.success() {
        return Some(Decision::Block);
    }

    let choice = String::from_utf8_lossy(&output.stdout).trim().to_string();
    match choice.as_str() {
        "Allow Once" => Some(Decision::AllowOnce),
        "Block & Kill" => Some(Decision::BlockAndKill),
        _ => Some(Decision::Block),
    }
}

fn escape_applescript(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
