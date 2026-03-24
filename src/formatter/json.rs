use serde::Serialize;
use crate::analyzer::DiagnosisReport;
use crate::collector::CollectedData;

#[derive(Serialize)]
struct Output<'a> {
    timestamp: String,
    hostname: String,
    service: Service,
    ports: Vec<u16>,
    workers: Workers,
    connections: Connections,
    recent_errors: Vec<&'a str>,
    diagnosis: Diagnosis<'a>,
    sources: Sources,
}

#[derive(Serialize)]
struct Service {
    active: bool,
    state: String,
    uptime_seconds: Option<u64>,
    pid: Option<u32>,
}

#[derive(Serialize)]
struct Workers {
    busy: Option<u32>,
    idle: Option<u32>,
    waiting: Option<u32>,
    sending: Option<u32>,
    keepalive: Option<u32>,
    reading: Option<u32>,
    dns: Option<u32>,
}

#[derive(Serialize)]
struct Connections {
    established: u32,
}

#[derive(Serialize)]
struct Diagnosis<'a> {
    backend_suspect: bool,
    findings: Vec<DiagnosisFinding<'a>>,
}

#[derive(Serialize)]
struct DiagnosisFinding<'a> {
    severity: &'a str,
    message: &'a str,
    suggestion: &'a str,
}

#[derive(Serialize)]
struct Sources {
    mod_status: SourceEntry,
    systemctl: SourceEntry,
    ps: SourceEntry,
    ss: SourceEntry,
    error_log: SourceEntry,
}

#[derive(Serialize)]
struct SourceEntry {
    enabled: bool,
    ok: bool,
    duration_ms: Option<u64>,
    error: Option<String>,
}

pub fn print(data: &CollectedData, report: &DiagnosisReport) {
    let timestamp = timestamp_now();
    let hostname = hostname();

    // Service
    let (active, state, uptime_secs, pid) = data.systemctl
        .as_ref()
        .and_then(|r| r.data.as_ref().ok())
        .map(|d| (
            d.active_state == "active",
            format!("{} ({})", d.active_state, d.sub_state),
            d.uptime_secs,
            d.main_pid,
        ))
        .unwrap_or_else(|| {
            let running = data.ps.as_ref()
                .and_then(|r| r.data.as_ref().ok())
                .map(|d| d.worker_count > 0)
                .unwrap_or(false);
            (running, if running { "running (from ps)".into() } else { "unknown".into() }, None, None)
        });

    // Workers
    let workers = data.mod_status
        .as_ref()
        .and_then(|r| r.data.as_ref().ok())
        .map(|d| Workers {
            busy: d.busy_workers,
            idle: d.idle_workers,
            waiting: Some(d.worker_counts.waiting),
            sending: Some(d.worker_counts.sending),
            keepalive: Some(d.worker_counts.keepalive),
            reading: Some(d.worker_counts.reading),
            dns: Some(d.worker_counts.dns),
        })
        .unwrap_or(Workers { busy: None, idle: None, waiting: None, sending: None, keepalive: None, reading: None, dns: None });

    // Connections
    let established = data.ss.as_ref()
        .and_then(|r| r.data.as_ref().ok())
        .map(|d| d.established_count)
        .unwrap_or(0);

    // Recent errors
    let recent_errors: Vec<&str> = data.error_log
        .as_ref()
        .and_then(|r| r.data.as_ref().ok())
        .map(|d| d.lines.iter().map(|s| s.as_str()).collect())
        .unwrap_or_default();

    // Diagnosis
    let findings: Vec<DiagnosisFinding> = report.findings.iter().map(|f| DiagnosisFinding {
        severity: match f.severity {
            crate::analyzer::Severity::Info     => "info",
            crate::analyzer::Severity::Warning  => "warning",
            crate::analyzer::Severity::Critical => "critical",
        },
        message: &f.message,
        suggestion: &f.suggestion,
    }).collect();

    fn make_entry<T>(result: Option<&crate::collector::SourceResult<T>>) -> SourceEntry {
        match result {
            None => SourceEntry { enabled: false, ok: false, duration_ms: None, error: None },
            Some(r) => SourceEntry {
                enabled: true,
                ok: r.data.is_ok(),
                duration_ms: Some(r.duration_ms),
                error: r.data.as_ref().err().map(|e| e.to_string()),
            },
        }
    }

    let output = Output {
        timestamp,
        hostname,
        service: Service { active, state, uptime_seconds: uptime_secs, pid },
        ports: data.ports.clone(),
        workers,
        connections: Connections { established },
        recent_errors,
        diagnosis: Diagnosis { backend_suspect: report.backend_suspect, findings },
        sources: Sources {
            mod_status: make_entry(data.mod_status.as_ref()),
            systemctl:  make_entry(data.systemctl.as_ref()),
            ps:         make_entry(data.ps.as_ref()),
            ss:         make_entry(data.ss.as_ref()),
            error_log:  make_entry(data.error_log.as_ref()),
        },
    };

    println!("{}", serde_json::to_string_pretty(&output).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}") ));
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn timestamp_now() -> String {
    std::process::Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            format!("t={secs}")
        })
}
