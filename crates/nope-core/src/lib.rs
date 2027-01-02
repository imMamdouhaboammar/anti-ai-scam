pub mod ai_analyzer;
pub mod detector;
pub mod ipc;
pub mod policy;
pub mod prompt;
pub mod store;
pub mod types;

pub use ai_analyzer::{AiAssessment, LocalAiAnalyzer, ThreatIntent};
pub use detector::{AnomalyDetector, DetectionFinding, UploadTracker};
pub use ipc::{IpcClient, IpcMessage, IpcResponse, IpcServer};
pub use policy::{AiAnalyzerConfig, PolicyConfig};
pub use prompt::resolve_decision;
pub use store::{IncidentStore, TimedRule, ALLOW_FOR_30_MIN_TTL};
pub use types::{ActionCategory, Decision, Incident, ProcessContext, Severity};
