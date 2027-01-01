mod eslogger;
mod monitor;
mod suspender;

use anti_ai_scam_core::{
    resolve_decision, AnomalyDetector, Decision, IncidentStore, PolicyConfig, ProcessContext,
    UploadTracker,
};
use clap::Parser;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: `handle_shutdown_signal` only performs an async-signal-safe atomic store.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "anti-ai-scam-daemon",
    version,
    about = "Anti-AI Scam macOS background AI guardian daemon"
)]
struct Args {
    /// Path to policy TOML file
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Run a single monitoring pass and exit
    #[arg(long)]
    once: bool,

    /// Stream real-time Apple Endpoint Security events via eslogger (requires sudo + Full Disk Access)
    #[arg(long)]
    kernel_mode: bool,

    /// Emit structured JSON logs to stderr
    #[arg(long, global = true)]
    json: bool,
}

fn main() {
    let args = Args::parse();
    let policy_path = args.policy.unwrap_or_else(PolicyConfig::default_config_path);
    let policy = match PolicyConfig::load_or_default(&policy_path) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("[anti-ai-scam-daemon] failed to load policy: {err}");
            std::process::exit(1);
        }
    };

    install_signal_handlers();
    let store = IncidentStore::new(IncidentStore::default_dir());
    let _ = store.ensure_dir();
    let pid_path = IncidentStore::default_dir().join("daemon.pid");
    let _ = fs::write(&pid_path, std::process::id().to_string());

    let detector = AnomalyDetector::new(policy.clone());

    if args.kernel_mode {
        if let Err(err) = eslogger::run_eslogger_stream(
            &policy,
            &detector,
            &store,
            &SHUTDOWN_REQUESTED,
            args.json,
        ) {
            eprintln!("[anti-ai-scam-daemon] kernel-mode error: {err}");
            let _ = fs::remove_file(&pid_path);
            std::process::exit(1);
        }
        let _ = fs::remove_file(&pid_path);
        eprintln!("[anti-ai-scam-daemon] shutdown complete");
        return;
    }

    let mut tracker = UploadTracker::new();
    let mut cooldowns: HashMap<(u32, String), Instant> = HashMap::new();
    let poll_interval = Duration::from_millis(policy.poll_interval_ms.max(500));

    eprintln!(
        "[anti-ai-scam-daemon] active — watching {} agent signatures (poll {}ms, freeze_on_alert={})",
        policy.watched_agents.len(),
        policy.poll_interval_ms,
        policy.freeze_on_alert
    );

    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        let samples = monitor::sample_watched_processes(&policy);
        for sample in samples {
            let findings = monitor::evaluate_sample(&sample, &detector, &mut tracker);
            for finding in findings {
                let key = (sample.pid, finding.fingerprint.clone());
                if let Some(last) = cooldowns.get(&key) {
                    if last.elapsed() < Duration::from_secs(30) {
                        continue;
                    }
                }
                cooldowns.insert(key, Instant::now());

                let mut incident = detector.finding_to_incident(
                    finding,
                    ProcessContext {
                        pid: Some(sample.pid),
                        process_name: sample.name.clone(),
                        command_line: None,
                        source: "macos-daemon".into(),
                    },
                );

                let froze = if policy.freeze_on_alert {
                    suspender::freeze_process(sample.pid).is_ok()
                } else {
                    false
                };

                let decision = resolve_decision(&store, &incident);
                incident.decision = Some(decision);
                let _ = store.append_incident(&incident);

                match decision {
                    Decision::AllowOnce
                    | Decision::AllowFor30Min
                    | Decision::AlwaysAllow
                    | Decision::Block => {
                        if froze {
                            let _ = suspender::resume_process(sample.pid);
                        }
                    }
                    Decision::BlockAndKill => {
                        let _ = suspender::terminate_process(sample.pid);
                    }
                }

                if args.json {
                    if let Ok(line) = serde_json::to_string(&incident) {
                        eprintln!("{line}");
                    }
                } else {
                    eprintln!(
                        "[anti-ai-scam-daemon] [{}] {} (PID {}) -> {:?}",
                        incident.severity.label(),
                        incident.title,
                        sample.pid,
                        decision
                    );
                }
            }
        }

        if args.once || SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            break;
        }
        thread::sleep(poll_interval);
    }

    let _ = fs::remove_file(&pid_path);
    eprintln!("[anti-ai-scam-daemon] shutdown complete");
}
