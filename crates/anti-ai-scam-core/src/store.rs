use crate::types::{Decision, Incident};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

pub const ALLOW_FOR_30_MIN_TTL: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("storage I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimedRule {
    pub decision: Decision,
    pub expires_at: DateTime<Utc>,
}

impl TimedRule {
    pub fn remaining_minutes(&self) -> i64 {
        (self.expires_at - Utc::now()).num_minutes().max(1)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RuleBook {
    /// Maps incident fingerprint -> persisted decision (AlwaysAllow or Block).
    #[serde(default)]
    rules: HashMap<String, Decision>,
    /// Maps incident fingerprint -> temporary decision that expires automatically.
    #[serde(default)]
    timed_rules: HashMap<String, TimedRule>,
}

#[derive(Debug, Clone)]
pub struct IncidentStore {
    root_dir: PathBuf,
}

impl IncidentStore {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    pub fn default_dir() -> PathBuf {
        if let Ok(custom) = std::env::var("ANTI_AI_SCAM_HOME") {
            return PathBuf::from(custom);
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".anti-ai-scam")
    }

    pub fn incidents_path(&self) -> PathBuf {
        self.root_dir.join("incidents.jsonl")
    }

    pub fn rules_path(&self) -> PathBuf {
        self.root_dir.join("rules.json")
    }

    pub fn socket_path(&self) -> PathBuf {
        self.root_dir.join("ui.sock")
    }

    pub fn ensure_dir(&self) -> Result<(), StoreError> {
        fs::create_dir_all(&self.root_dir).map_err(|source| StoreError::Io {
            path: self.root_dir.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&self.root_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    pub fn append_incident(&self, incident: &Incident) -> Result<(), StoreError> {
        self.ensure_dir()?;
        let path = self.incidents_path();
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|source| StoreError::Io {
                path: path.clone(),
                source,
            })?;
        let line = serde_json::to_string(incident)?;
        writeln!(file, "{line}").map_err(|source| StoreError::Io { path, source })?;
        Ok(())
    }

    pub fn read_recent_incidents(&self, limit: usize) -> Result<Vec<Incident>, StoreError> {
        let path = self.incidents_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&path).map_err(|source| StoreError::Io {
            path: path.clone(),
            source,
        })?;
        let reader = BufReader::new(file);
        let mut all = Vec::new();
        for line in reader.lines() {
            let line = line.map_err(|source| StoreError::Io {
                path: path.clone(),
                source,
            })?;
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(item) = serde_json::from_str::<Incident>(&line) {
                all.push(item);
            }
        }
        all.reverse();
        all.truncate(limit);
        Ok(all)
    }

    pub fn lookup_rule(&self, fingerprint: &str) -> Result<Option<Decision>, StoreError> {
        let book = self.load_rulebook()?;
        if let Some(decision) = book.rules.get(fingerprint).copied() {
            return Ok(Some(decision));
        }
        if let Some(timed) = book.timed_rules.get(fingerprint) {
            if timed.expires_at > Utc::now() {
                return Ok(Some(timed.decision));
            }
        }
        Ok(None)
    }

    pub fn save_rule(&self, fingerprint: &str, decision: Decision) -> Result<(), StoreError> {
        self.ensure_dir()?;
        let mut book = self.load_rulebook()?;
        book.rules.insert(fingerprint.to_string(), decision);
        let path = self.rules_path();
        let content = serde_json::to_string_pretty(&book)?;
        write_atomic(&path, content.as_bytes())
    }

    pub fn save_timed_rule(
        &self,
        fingerprint: &str,
        decision: Decision,
        ttl: Duration,
    ) -> Result<DateTime<Utc>, StoreError> {
        self.ensure_dir()?;
        let mut book = self.load_rulebook()?;
        let now = Utc::now();
        book.timed_rules.retain(|_, rule| rule.expires_at > now);
        let delta = chrono::Duration::from_std(ttl)
            .unwrap_or_else(|_| chrono::Duration::minutes(30));
        let expires_at = now + delta;
        book.timed_rules.insert(
            fingerprint.to_string(),
            TimedRule {
                decision,
                expires_at,
            },
        );
        let path = self.rules_path();
        let content = serde_json::to_string_pretty(&book)?;
        write_atomic(&path, content.as_bytes())?;
        Ok(expires_at)
    }

    pub fn list_rules(&self) -> Result<Vec<(String, Decision)>, StoreError> {
        let book = self.load_rulebook()?;
        let mut items: Vec<(String, Decision)> = book.rules.into_iter().collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(items)
    }

    pub fn list_timed_rules(&self) -> Result<Vec<(String, TimedRule)>, StoreError> {
        let book = self.load_rulebook()?;
        let now = Utc::now();
        let mut items: Vec<(String, TimedRule)> = book
            .timed_rules
            .into_iter()
            .filter(|(_, rule)| rule.expires_at > now)
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(items)
    }

    pub fn revoke_rule(&self, fingerprint: &str) -> Result<bool, StoreError> {
        let mut book = self.load_rulebook()?;
        let removed_perm = book.rules.remove(fingerprint).is_some();
        let removed_timed = book.timed_rules.remove(fingerprint).is_some();
        let removed = removed_perm || removed_timed;
        if removed {
            self.ensure_dir()?;
            let path = self.rules_path();
            let content = serde_json::to_string_pretty(&book)?;
            write_atomic(&path, content.as_bytes())?;
        }
        Ok(removed)
    }

    pub fn clear_rules(&self) -> Result<(), StoreError> {
        let path = self.rules_path();
        if path.exists() {
            fs::remove_file(&path).map_err(|source| StoreError::Io { path, source })?;
        }
        Ok(())
    }

    fn load_rulebook(&self) -> Result<RuleBook, StoreError> {
        let path = self.rules_path();
        if !path.exists() {
            return Ok(RuleBook::default());
        }
        let raw = fs::read_to_string(&path).map_err(|source| StoreError::Io { path, source })?;
        Ok(serde_json::from_str(&raw)?)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|source| StoreError::Io {
        path: tmp.clone(),
        source,
    })?;
    fs::rename(&tmp, path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ActionCategory, ProcessContext, Severity};
    use tempfile::TempDir;

    #[test]
    fn persists_incidents_and_rules_roundtrip() {
        let dir = TempDir::new().unwrap();
        let store = IncidentStore::new(dir.path());
        let inc = Incident::new(
            Severity::High,
            ActionCategory::SensitiveFileAccess,
            "SSH access",
            "Read ~/.ssh/id_rsa",
            ProcessContext {
                pid: Some(99),
                process_name: "claude".into(),
                command_line: None,
                source: "hook".into(),
            },
            "/Users/me/.ssh/id_rsa",
            vec!["rule=/.ssh/".into()],
            "path:/.ssh/",
        );
        store.append_incident(&inc).unwrap();
        store
            .save_rule("path:/.ssh/", Decision::AlwaysAllow)
            .unwrap();

        let recent = store.read_recent_incidents(10).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].id, inc.id);
        assert_eq!(
            store.lookup_rule("path:/.ssh/").unwrap(),
            Some(Decision::AlwaysAllow)
        );
    }

    #[test]
    fn timed_rule_allows_until_expiry_and_can_be_revoked() {
        let dir = TempDir::new().unwrap();
        let store = IncidentStore::new(dir.path());

        let expires = store
            .save_timed_rule(
                "ai:obfuscation_or_entropy",
                Decision::AllowFor30Min,
                ALLOW_FOR_30_MIN_TTL,
            )
            .unwrap();
        assert!(expires > Utc::now());
        assert_eq!(
            store.lookup_rule("ai:obfuscation_or_entropy").unwrap(),
            Some(Decision::AllowFor30Min)
        );
        assert_eq!(store.list_timed_rules().unwrap().len(), 1);

        assert!(store.revoke_rule("ai:obfuscation_or_entropy").unwrap());
        assert_eq!(store.lookup_rule("ai:obfuscation_or_entropy").unwrap(), None);
    }

    #[test]
    fn expired_timed_rule_is_ignored() {
        let dir = TempDir::new().unwrap();
        let store = IncidentStore::new(dir.path());
        store.ensure_dir().unwrap();

        let expired_json = serde_json::json!({
            "rules": {},
            "timed_rules": {
                "ai:obfuscation_or_entropy": {
                    "decision": "allow_for_30_min",
                    "expires_at": "2020-01-01T00:00:00Z"
                }
            }
        });
        fs::write(store.rules_path(), expired_json.to_string()).unwrap();

        assert_eq!(store.lookup_rule("ai:obfuscation_or_entropy").unwrap(), None);
        assert!(store.list_timed_rules().unwrap().is_empty());
    }

    #[test]
    fn legacy_rulebook_without_timed_rules_loads_cleanly() {
        let dir = TempDir::new().unwrap();
        let store = IncidentStore::new(dir.path());
        store.ensure_dir().unwrap();
        fs::write(
            store.rules_path(),
            r#"{"rules":{"path:/.ssh/":"always_allow"}}"#,
        )
        .unwrap();

        assert_eq!(
            store.lookup_rule("path:/.ssh/").unwrap(),
            Some(Decision::AlwaysAllow)
        );
        assert!(store.list_timed_rules().unwrap().is_empty());
    }
}
