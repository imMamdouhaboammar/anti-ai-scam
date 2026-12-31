use anti_ai_scam_core::{AnomalyDetector, DetectionFinding, PolicyConfig, UploadTracker};
use std::collections::{HashMap, HashSet};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ObservedProcess {
    pub pid: u32,
    pub name: String,
    pub bytes_out: u64,
    pub remote_hosts: Vec<String>,
    pub open_files: Vec<String>,
}

/// Collects live macOS process network usage (`nettop`) and open files/sockets (`lsof`)
/// for processes matching `policy.watched_agents`.
pub fn sample_watched_processes(policy: &PolicyConfig) -> Vec<ObservedProcess> {
    let mut by_pid: HashMap<u32, ObservedProcess> = HashMap::new();

    for (pid, name, bytes_out) in read_nettop_bytes_out() {
        if !policy.is_watched_process(&name) {
            continue;
        }
        by_pid.insert(
            pid,
            ObservedProcess {
                pid,
                name,
                bytes_out,
                remote_hosts: Vec::new(),
                open_files: Vec::new(),
            },
        );
    }

    if by_pid.is_empty() {
        return Vec::new();
    }

    let pid_list: Vec<String> = by_pid.keys().map(|p| p.to_string()).collect();
    let (hosts_map, files_map) = read_lsof_details(&pid_list);

    for (pid, proc_entry) in &mut by_pid {
        if let Some(hosts) = hosts_map.get(pid) {
            proc_entry.remote_hosts = hosts.iter().cloned().collect();
        }
        if let Some(files) = files_map.get(pid) {
            proc_entry.open_files = files.iter().cloned().collect();
        }
    }

    by_pid.into_values().collect()
}

pub fn evaluate_sample(
    sample: &ObservedProcess,
    detector: &AnomalyDetector,
    tracker: &mut UploadTracker,
) -> Vec<DetectionFinding> {
    let mut findings = Vec::new();

    if let Some(spike) =
        tracker.observe(sample.pid, &sample.name, sample.bytes_out, detector.policy())
    {
        findings.push(spike);
    }

    for host in &sample.remote_hosts {
        if let Some(domain_finding) = detector.scan_domain(host) {
            findings.push(domain_finding);
        }
    }

    for path in &sample.open_files {
        if let Some(path_finding) = detector.scan_path(path) {
            findings.push(path_finding);
        }
    }

    findings
}

/// Parses `nettop -P -L 1 -J bytes_out -n` output on macOS.
/// Format per row: `process_name.pid,bytes_out,`
fn read_nettop_bytes_out() -> Vec<(u32, String, u64)> {
    let Ok(output) = Command::new("nettop")
        .args(["-P", "-L", "1", "-J", "bytes_out", "-n"])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    parse_nettop_csv(&String::from_utf8_lossy(&output.stdout))
}

pub fn parse_nettop_csv(raw: &str) -> Vec<(u32, String, u64)> {
    let mut results = Vec::new();
    for line in raw.lines().skip(1) {
        let mut cols = line.split(',');
        let Some(proc_col) = cols.next() else {
            continue;
        };
        let Some(bytes_col) = cols.next() else {
            continue;
        };
        let Some((name, pid_str)) = proc_col.trim().rsplit_once('.') else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let Ok(bytes_out) = bytes_col.trim().parse::<u64>() else {
            continue;
        };
        results.push((pid, name.to_string(), bytes_out));
    }
    results
}

fn read_lsof_details(
    pids: &[String],
) -> (HashMap<u32, HashSet<String>>, HashMap<u32, HashSet<String>>) {
    let mut hosts: HashMap<u32, HashSet<String>> = HashMap::new();
    let mut files: HashMap<u32, HashSet<String>> = HashMap::new();

    if pids.is_empty() {
        return (hosts, files);
    }

    let pid_arg = pids.join(",");
    let Ok(output) = Command::new("lsof")
        .args(["-P", "-n", "-F", "pn", "-p", &pid_arg])
        .output()
    else {
        return (hosts, files);
    };

    if !output.status.success() {
        return (hosts, files);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut current_pid: Option<u32> = None;

    for line in stdout.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            current_pid = pid_str.parse::<u32>().ok();
        } else if let Some(name) = line.strip_prefix('n') {
            let Some(pid) = current_pid else {
                continue;
            };
            if name.contains("->") {
                if let Some(remote) = name.split("->").nth(1) {
                    let host = remote
                        .split(':')
                        .next()
                        .unwrap_or(remote)
                        .trim_matches(['[', ']'])
                        .to_string();
                    hosts.entry(pid).or_default().insert(host);
                }
            } else if name.starts_with('/') {
                files.entry(pid).or_default().insert(name.to_string());
            }
        }
    }

    (hosts, files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_nettop_csv_rows() {
        let csv = ",bytes_out,\nClaude.1234,5480000,\nCursor Helper.5678,1024,\n";
        let rows = parse_nettop_csv(csv);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], (1234, "Claude".to_string(), 5_480_000));
        assert_eq!(rows[1], (5678, "Cursor Helper".to_string(), 1024));
    }
}
