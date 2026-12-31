use crate::types::{Decision, Incident};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("IPC JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("IPC server closed connection before responding")]
    EmptyResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcMessage {
    PromptDecision { incident: Box<Incident> },
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    DecisionMade {
        incident_id: String,
        decision: Decision,
    },
    Pong {
        version: String,
    },
}

pub struct IpcClient {
    socket_path: PathBuf,
}

impl IpcClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn request_decision(
        &self,
        incident: &Incident,
        timeout: Duration,
    ) -> Result<Decision, IpcError> {
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;

        let msg = IpcMessage::PromptDecision {
            incident: Box::new(incident.clone()),
        };
        let payload = serde_json::to_string(&msg)?;
        writeln!(stream, "{payload}")?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 {
            return Err(IpcError::EmptyResponse);
        }
        match serde_json::from_str::<IpcResponse>(&line)? {
            IpcResponse::DecisionMade { decision, .. } => Ok(decision),
            IpcResponse::Pong { .. } => Err(IpcError::EmptyResponse),
        }
    }

    pub fn ping(&self) -> bool {
        let Ok(mut stream) = UnixStream::connect(&self.socket_path) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let Ok(payload) = serde_json::to_string(&IpcMessage::Ping) else {
            return false;
        };
        if writeln!(stream, "{payload}").is_err() {
            return false;
        }
        let mut line = String::new();
        let mut reader = BufReader::new(stream);
        matches!(reader.read_line(&mut line), Ok(n) if n > 0)
    }
}

pub struct IpcServer {
    listener: UnixListener,
    socket_path: PathBuf,
}

impl IpcServer {
    pub fn bind(socket_path: impl AsRef<Path>) -> Result<Self, IpcError> {
        let path = socket_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path)?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(Self {
            listener,
            socket_path: path,
        })
    }

    pub fn accept_one<F>(&self, handler: F) -> Result<(), IpcError>
    where
        F: FnOnce(IpcMessage) -> IpcResponse,
    {
        let (mut stream, _) = self.listener.accept()?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let req: IpcMessage = serde_json::from_str(&line)?;
        let resp = handler(req);
        let encoded = serde_json::to_string(&resp)?;
        writeln!(stream, "{encoded}")?;
        stream.flush()?;
        Ok(())
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ActionCategory, ProcessContext, Severity};
    use std::thread;
    use tempfile::TempDir;

    #[test]
    fn unix_socket_decision_roundtrip() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("ui.sock");
        let server = IpcServer::bind(&sock).unwrap();

        let handle = thread::spawn(move || {
            server
                .accept_one(|msg| match msg {
                    IpcMessage::PromptDecision { incident } => IpcResponse::DecisionMade {
                        incident_id: incident.id,
                        decision: Decision::Block,
                    },
                    IpcMessage::Ping => IpcResponse::Pong {
                        version: "0.1.0".into(),
                    },
                })
                .unwrap();
        });

        let client = IpcClient::new(&sock);
        let incident = Incident::new(
            Severity::Critical,
            ActionCategory::SecretExposure,
            "Key leak",
            "Detected API key",
            ProcessContext {
                pid: Some(10),
                process_name: "codex".into(),
                command_line: None,
                source: "hook".into(),
            },
            "OpenAI API Key",
            vec![],
            "secret:openai",
        );

        let decision = client
            .request_decision(&incident, Duration::from_secs(5))
            .unwrap();
        assert_eq!(decision, Decision::Block);
        handle.join().unwrap();
    }
}
