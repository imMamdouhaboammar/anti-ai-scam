use crate::ipc::IpcClient;
use crate::store::{IncidentStore, ALLOW_FOR_30_MIN_TTL};
use crate::types::{Decision, Incident};
use std::process::Command;
use std::time::Duration;

/// Resolve a user decision for an incident:
/// 1. Persisted rulebook (`AlwaysAllow` / active `AllowFor30Min` / `Block`)
/// 2. Live Swift `AntiAIScamApp` over Unix socket (`~/.anti-ai-scam/ui.sock`)
/// 3. Native macOS `osascript` dialog fallback (unless `ANTI_AI_SCAM_NONINTERACTIVE=1`)
/// 4. Fail-closed `Decision::Block`
pub fn resolve_decision(store: &IncidentStore, incident: &Incident) -> Decision {
    if let Ok(Some(saved)) = store.lookup_rule(&incident.fingerprint) {
        return saved;
    }

    if let Ok(forced) = std::env::var("ANTI_AI_SCAM_DECISION") {
        let decision = match forced.as_str() {
            "allow" | "allow_once" => Decision::AllowOnce,
            "allow_30m" | "allow_for_30_min" => Decision::AllowFor30Min,
            "always_allow" => Decision::AlwaysAllow,
            "kill" | "block_and_kill" => Decision::BlockAndKill,
            _ => Decision::Block,
        };
        persist_decision_if_needed(store, &incident.fingerprint, decision);
        return decision;
    }

    let client = IpcClient::new(store.socket_path());
    if let Ok(decision) = client.request_decision(incident, Duration::from_secs(60)) {
        persist_decision_if_needed(store, &incident.fingerprint, decision);
        return decision;
    }

    if std::env::var("ANTI_AI_SCAM_NONINTERACTIVE").as_deref() == Ok("1") {
        return Decision::Block;
    }

    let decision = prompt_macos_osascript(incident).unwrap_or(Decision::Block);
    persist_decision_if_needed(store, &incident.fingerprint, decision);
    decision
}

fn persist_decision_if_needed(store: &IncidentStore, fingerprint: &str, decision: Decision) {
    match decision {
        Decision::AlwaysAllow => {
            let _ = store.save_rule(fingerprint, decision);
        }
        Decision::AllowFor30Min => {
            let _ = store.save_timed_rule(fingerprint, decision, ALLOW_FOR_30_MIN_TTL);
        }
        Decision::AllowOnce | Decision::Block | Decision::BlockAndKill => {}
    }
}

fn supports_process_kill(incident: &Incident) -> bool {
    matches!(incident.process.source.as_str(), "macos-daemon" | "eslogger")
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
    let buttons = if supports_process_kill(incident) {
        r#"{"Block & Kill", "Block", "Allow 30 min"}"#
    } else {
        r#"{"Block", "Allow Once", "Allow 30 min"}"#
    };
    let script = format!(
        r#"button returned of (display dialog "{escaped}" with title "Anti-AI Scam — Suspicious AI Activity" buttons {buttons} default button "Block" with icon caution giving up after 45)"#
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
        "Allow 30 min" => Some(Decision::AllowFor30Min),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ActionCategory, ProcessContext, Severity};
    use tempfile::TempDir;

    fn sample_incident(source: &str) -> Incident {
        Incident::new(
            Severity::High,
            ActionCategory::SuspiciousShellCommand,
            "AI Anomaly",
            "High-entropy token",
            ProcessContext {
                pid: Some(1234),
                process_name: "claude".into(),
                command_line: None,
                source: source.into(),
            },
            "cat script.sh",
            vec![],
            "ai:obfuscation_or_entropy",
        )
    }

    #[test]
    fn persist_allow_for_30_min_short_circuits_subsequent_lookups() {
        let dir = TempDir::new().unwrap();
        let store = IncidentStore::new(dir.path());
        let incident = sample_incident("hook:claude");

        persist_decision_if_needed(&store, &incident.fingerprint, Decision::AllowFor30Min);
        assert_eq!(
            store.lookup_rule(&incident.fingerprint).unwrap(),
            Some(Decision::AllowFor30Min)
        );
        assert_eq!(resolve_decision(&store, &incident), Decision::AllowFor30Min);
    }

    #[test]
    fn kill_button_only_shown_for_daemon_sources() {
        assert!(supports_process_kill(&sample_incident("macos-daemon")));
        assert!(supports_process_kill(&sample_incident("eslogger")));
        assert!(!supports_process_kill(&sample_incident("hook:claude")));
        assert!(!supports_process_kill(&sample_incident("local-proxy")));
    }
}
