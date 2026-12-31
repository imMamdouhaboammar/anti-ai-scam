use anti_ai_scam_core::{
    resolve_decision, ActionCategory, AnomalyDetector, Decision, Incident, IncidentStore,
    LocalAiAnalyzer, PolicyConfig, ProcessContext, Severity,
};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub struct ProxyConfig {
    pub listen_addr: String,
    pub policy: PolicyConfig,
    pub store: IncidentStore,
}

pub fn run_proxy(cfg: ProxyConfig) -> io::Result<()> {
    let listener = TcpListener::bind(&cfg.listen_addr)?;
    eprintln!(
        "[anti-ai-scam-proxy] listening on http://{} (upload threshold: {} bytes, blocked domains: {})",
        cfg.listen_addr,
        cfg.policy.upload_spike_bytes,
        cfg.policy.blocked_domains.len()
    );
    serve_listener(listener, Arc::new(cfg))
}

pub fn serve_listener(listener: TcpListener, cfg: Arc<ProxyConfig>) -> io::Result<()> {
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        let shared = Arc::clone(&cfg);
        thread::spawn(move || {
            let _ = handle_client(stream, &shared);
        });
    }
    Ok(())
}

fn handle_client(mut client: TcpStream, cfg: &ProxyConfig) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(15)))?;
    let raw_request = read_http_head_and_prefix(&mut client)?;
    if raw_request.is_empty() {
        return Ok(());
    }

    let head_str = String::from_utf8_lossy(&raw_request);
    let Some(first_line) = head_str.lines().next() else {
        return Ok(());
    };
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }

    let method = parts[0];
    let target = parts[1];
    let detector = AnomalyDetector::new(cfg.policy.clone());

    if method.eq_ignore_ascii_case("CONNECT") {
        return handle_connect_tunnel(client, target, &detector, cfg);
    }

    handle_http_forward(client, target, &raw_request, &detector, cfg)
}

fn handle_connect_tunnel(
    mut client: TcpStream,
    authority: &str,
    detector: &AnomalyDetector,
    cfg: &ProxyConfig,
) -> io::Result<()> {
    let host = extract_host(authority);
    if let Some(finding) = detector.scan_domain(&host) {
        let decision = record_and_decide(
            &cfg.store,
            detector.finding_to_incident(finding, proxy_process(&host)),
        );
        if !decision.is_allowed() {
            return write_blocked_response(&mut client, "Blocked telemetry/untrusted host");
        }
    }

    let upstream = match TcpStream::connect(authority) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return Ok(());
        }
    };

    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.set_read_timeout(None)?;
    upstream.set_read_timeout(None)?;

    let mut client_rx = client.try_clone()?;
    let mut upstream_tx = upstream.try_clone()?;
    let mut upstream_rx = upstream;
    let mut client_tx = client;

    let store_clone = cfg.store.clone();
    let ai_cfg = cfg.policy.ai.clone();
    let spike_limit = cfg.policy.upload_spike_bytes;
    let host_label = host.clone();

    // Meter client -> upstream (upload direction) and pause/block on spike
    let upload_thread = thread::spawn(move || {
        let ai = LocalAiAnalyzer::new(ai_cfg);
        let mut buf = [0u8; 16384];
        let mut uploaded: u64 = 0;
        let mut alerted = false;

        while let Ok(n) = client_rx.read(&mut buf) {
            if n == 0 {
                break;
            }
            uploaded = uploaded.saturating_add(n as u64);

            if !alerted && uploaded >= spike_limit {
                alerted = true;
                let mb = uploaded as f64 / (1024.0 * 1024.0);
                let mut incident = Incident::new(
                    Severity::Critical,
                    ActionCategory::NetworkUploadSpike,
                    format!("HTTPS upload spike to {host_label}"),
                    format!(
                        "AI tool uploaded {mb:.2} MiB over HTTPS tunnel to '{host_label}' (threshold: {:.2} MiB).",
                        spike_limit as f64 / (1024.0 * 1024.0)
                    ),
                    proxy_process(&host_label),
                    host_label.clone(),
                    vec![format!("uploaded_bytes={uploaded}")],
                    format!("proxy_upload:{}", host_label.to_ascii_lowercase()),
                );
                incident.ai_assessment = Some(ai.assess(&incident));
                let decision = record_and_decide(&store_clone, incident);
                if !decision.is_allowed() {
                    let _ = upstream_tx.shutdown(Shutdown::Both);
                    let _ = client_rx.shutdown(Shutdown::Both);
                    break;
                }
            }

            if upstream_tx.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = upstream_tx.shutdown(Shutdown::Write);
    });

    let _ = io::copy(&mut upstream_rx, &mut client_tx);
    let _ = client_tx.shutdown(Shutdown::Write);
    let _ = upload_thread.join();
    Ok(())
}

fn handle_http_forward(
    mut client: TcpStream,
    target_url: &str,
    raw_request: &[u8],
    detector: &AnomalyDetector,
    cfg: &ProxyConfig,
) -> io::Result<()> {
    let (host, port) = parse_http_url_host_port(target_url, raw_request);

    if let Some(finding) = detector.scan_domain(&host) {
        let decision = record_and_decide(
            &cfg.store,
            detector.finding_to_incident(finding, proxy_process(&host)),
        );
        if !decision.is_allowed() {
            return write_blocked_response(&mut client, "Blocked telemetry/untrusted host");
        }
    }

    let text_view = String::from_utf8_lossy(raw_request);
    let secret_findings = detector.scan_text_for_secrets(&text_view);
    if let Some(top) = secret_findings.into_iter().next() {
        let decision = record_and_decide(
            &cfg.store,
            detector.finding_to_incident(top, proxy_process(&host)),
        );
        if !decision.is_allowed() {
            return write_blocked_response(&mut client, "Secret detected in outbound request");
        }
    }

    let addr = format!("{host}:{port}");
    let mut upstream = match TcpStream::connect(&addr) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return Ok(());
        }
    };

    upstream.write_all(raw_request)?;
    upstream.flush()?;
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(15)));

    let mut resp_buf = [0u8; 8192];
    while let Ok(n) = upstream.read(&mut resp_buf) {
        if n == 0 {
            break;
        }
        if client.write_all(&resp_buf[..n]).is_err() {
            break;
        }
    }
    Ok(())
}

fn read_http_head_and_prefix(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;

    while buf.len() < 128 * 1024 {
        let n = match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                break;
            }
            Err(e) => return Err(e),
        };
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
            }
        }
        if let Some(end) = header_end {
            let content_len = extract_content_length(&buf[..end]).unwrap_or(0);
            if buf.len() >= end + content_len || content_len == 0 {
                break;
            }
        }
    }
    Ok(buf)
}

fn extract_content_length(headers: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(headers);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                return v.trim().parse::<usize>().ok();
            }
        }
    }
    None
}

fn extract_host(authority: &str) -> String {
    authority
        .split(':')
        .next()
        .unwrap_or(authority)
        .trim_matches(['[', ']'])
        .to_string()
}

fn parse_http_url_host_port(url: &str, raw_request: &[u8]) -> (String, u16) {
    let stripped = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"));

    if let Some(rest) = stripped {
        let authority = rest.split('/').next().unwrap_or(rest);
        if let Some((h, p)) = authority.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h.to_string(), port);
            }
        }
        return (authority.to_string(), 80);
    }

    let text = String::from_utf8_lossy(raw_request);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let authority = v.trim();
                if let Some((h, p)) = authority.rsplit_once(':') {
                    if let Ok(port) = p.parse::<u16>() {
                        return (h.to_string(), port);
                    }
                }
                return (authority.to_string(), 80);
            }
        }
    }
    ("127.0.0.1".to_string(), 80)
}

fn proxy_process(target: &str) -> ProcessContext {
    ProcessContext {
        pid: None,
        process_name: "ai-proxy-client".into(),
        command_line: Some(format!("outbound -> {target}")),
        source: "local-proxy".into(),
    }
}

fn record_and_decide(store: &IncidentStore, mut incident: Incident) -> Decision {
    let decision = resolve_decision(store, &incident);
    incident.decision = Some(decision);
    let _ = store.append_incident(&incident);
    decision
}

fn write_blocked_response(client: &mut TcpStream, reason: &str) -> io::Result<()> {
    let body = format!("Anti-AI Scam Blocked: {reason}\n");
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    client.write_all(resp.as_bytes())?;
    client.flush()
}
