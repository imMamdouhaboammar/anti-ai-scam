use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn anti_ai_scam_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anti-ai-scam")
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn wait_for_port(addr: &str) {
    for _ in 0..50 {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("proxy did not start listening on {addr}");
}

#[test]
fn proxy_blocks_telemetry_connect_and_secret_http_while_forwarding_benign() {
    let tmp = TempDir::new().unwrap();
    let proxy_port = free_port();
    let proxy_addr = format!("127.0.0.1:{proxy_port}");

    // Start a tiny local upstream HTTP server for benign + secret tests
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for incoming in upstream_listener.incoming().flatten() {
            let mut s = incoming;
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
            );
        }
    });

    let _proxy = ChildGuard(
        Command::new(anti_ai_scam_bin())
            .args(["proxy", "--listen", &proxy_addr])
            .env("ANTI_AI_SCAM_HOME", tmp.path())
            .env("ANTI_AI_SCAM_NONINTERACTIVE", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for_port(&proxy_addr);

    // 1. Blocked telemetry domain over HTTPS CONNECT -> 403
    let mut s1 = TcpStream::connect(&proxy_addr).unwrap();
    s1.write_all(
        b"CONNECT statsig.anthropic.com:443 HTTP/1.1\r\nHost: statsig.anthropic.com:443\r\n\r\n",
    )
    .unwrap();
    let mut r1 = String::new();
    s1.read_to_string(&mut r1).unwrap();
    assert!(r1.starts_with("HTTP/1.1 403 Forbidden"), "got: {r1}");

    // 2. Outbound HTTP POST containing an Anthropic API key -> 403
    let body = "leak=sk-ant-api03-secretpayload1234567890abcdef";
    let req2 = format!(
        "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let mut s2 = TcpStream::connect(&proxy_addr).unwrap();
    s2.write_all(req2.as_bytes()).unwrap();
    let mut r2 = String::new();
    s2.read_to_string(&mut r2).unwrap();
    assert!(r2.starts_with("HTTP/1.1 403 Forbidden"), "got: {r2}");

    // 3. Benign HTTP GET -> 200 OK
    let req3 = format!(
        "GET http://127.0.0.1:{upstream_port}/health HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    let mut s3 = TcpStream::connect(&proxy_addr).unwrap();
    s3.write_all(req3.as_bytes()).unwrap();
    let mut r3 = String::new();
    s3.read_to_string(&mut r3).unwrap();
    assert!(r3.starts_with("HTTP/1.1 200 OK"), "got: {r3}");
}
