use crate::ai_analyzer::AiAssessment;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionCategory {
    NetworkUploadSpike,
    TelemetryEndpoint,
    SecretExposure,
    SensitiveFileAccess,
    SuspiciousShellCommand,
    BulkCodeExfiltration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    AllowOnce,
    #[serde(rename = "allow_for_30_min")]
    AllowFor30Min,
    AlwaysAllow,
    Block,
    BlockAndKill,
}

impl Decision {
    pub fn is_allowed(self) -> bool {
        matches!(self, Self::AllowOnce | Self::AllowFor30Min | Self::AlwaysAllow)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessContext {
    pub pid: Option<u32>,
    pub process_name: String,
    pub command_line: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub category: ActionCategory,
    pub title: String,
    pub summary: String,
    pub process: ProcessContext,
    pub target: String,
    pub evidence: Vec<String>,
    pub fingerprint: String,
    pub decision: Option<Decision>,
    #[serde(default)]
    pub ai_assessment: Option<AiAssessment>,
}

impl Incident {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        severity: Severity,
        category: ActionCategory,
        title: impl Into<String>,
        summary: impl Into<String>,
        process: ProcessContext,
        target: impl Into<String>,
        evidence: Vec<String>,
        fingerprint: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            severity,
            category,
            title: title.into(),
            summary: summary.into(),
            process,
            target: target.into(),
            evidence,
            fingerprint: fingerprint.into(),
            decision: None,
            ai_assessment: None,
        }
    }
}
