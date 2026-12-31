use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read policy file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse policy TOML: {0}")]
    Parse(#[from] toml::de::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAnalyzerConfig {
    /// Enable optional local Ollama enrichment (100% local, never leaves machine).
    pub ollama_enabled: bool,
    /// Local Ollama HTTP endpoint.
    pub ollama_endpoint: String,
    /// Local Ollama model name (e.g., `llama3.2:3b`, `qwen2.5-coder:3b`).
    pub ollama_model: String,
    /// Timeout in milliseconds before falling back to deterministic local AI scoring.
    pub ollama_timeout_ms: u64,
}

impl Default for AiAnalyzerConfig {
    fn default() -> Self {
        Self {
            ollama_enabled: false,
            ollama_endpoint: "http://127.0.0.1:11434".into(),
            ollama_model: "llama3.2:3b".into(),
            ollama_timeout_ms: 2500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Bytes uploaded within a single poll window that trigger an anomaly alert.
    pub upload_spike_bytes: u64,
    /// Minimum multiplier over rolling baseline upload rate to flag a spike.
    pub upload_spike_multiplier: f64,
    /// Poll interval in milliseconds for the macOS process/network daemon.
    pub poll_interval_ms: u64,
    /// Whether the daemon should SIGSTOP offending AI desktop processes while waiting for user approval.
    pub freeze_on_alert: bool,
    /// Process name substrings watched by the daemon.
    pub watched_agents: Vec<String>,
    /// Domains known for silent telemetry/analytics or unauthorized upload endpoints.
    pub blocked_domains: Vec<String>,
    /// Domains explicitly permitted for normal model inference (still subject to spike/secret checks).
    pub allowed_domains: Vec<String>,
    /// Sensitive path patterns that AI tools should not read or exfiltrate without approval.
    pub sensitive_paths: Vec<String>,
    /// Local AI risk analyzer configuration.
    #[serde(default)]
    pub ai: AiAnalyzerConfig,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            upload_spike_bytes: 2 * 1024 * 1024, // 2 MiB per window
            upload_spike_multiplier: 4.0,
            poll_interval_ms: 2000,
            freeze_on_alert: true,
            watched_agents: vec![
                "claude".into(),
                "cursor".into(),
                "windsurf".into(),
                "codex".into(),
                "copilot".into(),
                "aider".into(),
                "cline".into(),
                "antigravity".into(),
                "chatgpt".into(),
                "ollama".into(),
            ],
            blocked_domains: vec![
                "statsig.anthropic.com".into(),
                "sentry.io".into(),
                "segment.io".into(),
                "api.segment.io".into(),
                "mixpanel.com".into(),
                "amplitude.com".into(),
                "posthog.com".into(),
                "datadoghq.com".into(),
                "telemetry.cursor.sh".into(),
                "metrics.cursor.sh".into(),
            ],
            allowed_domains: vec![
                "api.anthropic.com".into(),
                "api.openai.com".into(),
                "generativelanguage.googleapis.com".into(),
                "github.com".into(),
            ],
            sensitive_paths: vec![
                "/.ssh/".into(),
                "/.aws/".into(),
                "/.gnupg/".into(),
                "/.kube/".into(),
                "/.npmrc".into(),
                "/.pypirc".into(),
                "/.netrc".into(),
                "/.git-credentials".into(),
                "/Library/Keychains/".into(),
                "/.env".into(),
                ".env.local".into(),
                ".env.production".into(),
                "id_rsa".into(),
                "id_ed25519".into(),
                "credentials.json".into(),
                "service-account".into(),
            ],
            ai: AiAnalyzerConfig::default(),
        }
    }
}

impl PolicyConfig {
    pub fn default_config_path() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".config/anti-ai-scam/policy.toml")
    }

    pub fn load_or_default(path: &Path) -> Result<Self, PolicyError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let parsed: PolicyConfig = toml::from_str(&content)?;
        Ok(parsed)
    }

    pub fn save(&self, path: &Path) -> Result<(), PolicyError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| PolicyError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let serialized = toml::to_string_pretty(self).unwrap_or_default();
        fs::write(path, serialized).map_err(|source| PolicyError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn is_watched_process(&self, process_name: &str) -> bool {
        let lower = process_name.to_ascii_lowercase();
        self.watched_agents
            .iter()
            .any(|agent| lower.contains(&agent.to_ascii_lowercase()))
    }

    pub fn is_blocked_domain(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        self.blocked_domains.iter().any(|blocked| {
            let b = blocked.to_ascii_lowercase();
            lower == b || lower.ends_with(&format!(".{b}"))
        })
    }
}
