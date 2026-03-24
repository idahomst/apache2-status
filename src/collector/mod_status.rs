use std::collections::HashMap;
use std::time::Duration;
use crate::errors::SourceError;

#[derive(Debug, Clone, Default)]
pub struct WorkerCounts {
    pub waiting: u32,
    pub starting: u32,
    pub reading: u32,
    pub sending: u32,
    pub keepalive: u32,
    pub dns: u32,
    pub closing: u32,
    pub logging: u32,
    pub graceful: u32,
    pub idle_cleanup: u32,
    pub open: u32,
}

#[derive(Debug, Clone, Default)]
pub struct RequestInfo {
    pub pid: u32,
    pub mode: char,
    pub cpu: f64,
    pub ss: u64,   // seconds since request started
    pub req: u64,  // milliseconds to process last req
    pub conn: f64,
    pub child: f64,
    pub slot: f64,
    pub client: String,
    pub vhost: String,
    pub request: String,
}

#[derive(Debug, Clone, Default)]
pub struct ModStatusData {
    pub total_accesses: Option<u64>,
    pub total_kbytes: Option<u64>,
    pub uptime_secs: Option<u64>,
    pub busy_workers: Option<u32>,
    pub idle_workers: Option<u32>,
    pub scoreboard: String,
    pub worker_counts: WorkerCounts,
    pub requests: Vec<RequestInfo>,
    pub raw: String,
}

pub fn collect(port: u16, timeout: Duration) -> Result<ModStatusData, SourceError> {
    let url = format!("http://127.0.0.1:{}/server-status?auto", port);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(timeout)
        .timeout_read(timeout)
        .build();

    let resp = agent.get(&url).call().map_err(|e| match e {
        ureq::Error::Status(403, _) => SourceError::HttpError(403, "mod_status returned 403 Forbidden".into()),
        ureq::Error::Status(404, _) => SourceError::HttpError(404, "mod_status not loaded (404)".into()),
        ureq::Error::Status(code, _) => SourceError::HttpError(code, format!("HTTP {code}")),
        ureq::Error::Transport(t) => {
            let msg = t.to_string();
            if msg.contains("timed out") || msg.contains("timeout") {
                SourceError::Timeout
            } else if msg.contains("Connection refused") || msg.contains("os error 111") {
                SourceError::NotFound("Apache not listening (connection refused)".into())
            } else {
                SourceError::Io(msg)
            }
        }
    })?;

    let body = resp.into_string().map_err(|e| SourceError::Io(e.to_string()))?;
    parse_auto_format(&body)
}

pub fn parse_auto_format_pub(body: &str) -> Result<ModStatusData, SourceError> {
    parse_auto_format(body)
}

fn parse_auto_format(body: &str) -> Result<ModStatusData, SourceError> {
    let mut data = ModStatusData { raw: body.to_string(), ..Default::default() };
    let mut kv: HashMap<&str, &str> = HashMap::new();

    for line in body.lines() {
        if let Some((k, v)) = line.split_once(": ") {
            kv.insert(k.trim(), v.trim());
        }
    }

    data.total_accesses = kv.get("Total Accesses").and_then(|v| v.parse().ok());
    data.total_kbytes = kv.get("Total kBytes").and_then(|v| v.parse().ok());
    data.uptime_secs = kv.get("Uptime").and_then(|v| v.parse().ok());
    data.busy_workers = kv.get("BusyWorkers").and_then(|v| v.parse().ok());
    data.idle_workers = kv.get("IdleWorkers").and_then(|v| v.parse().ok());
    data.scoreboard = kv.get("Scoreboard").unwrap_or(&"").to_string();

    data.worker_counts = count_scoreboard(&data.scoreboard);

    // Parse per-request lines:
    // PID M CPU SS Req Conn Child Slot Client VHost Request
    for line in body.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 11 { continue; }
        // First field must be numeric (PID)
        let Ok(pid) = fields[0].parse::<u32>() else { continue };
        // Second field is single char mode
        let mode = fields[1].chars().next().unwrap_or('?');
        if !"_SRWKDCLGI.".contains(mode) { continue; }

        data.requests.push(RequestInfo {
            pid,
            mode,
            cpu: fields[2].parse().unwrap_or(0.0),
            ss: fields[3].parse().unwrap_or(0),
            req: fields[4].parse().unwrap_or(0),
            conn: fields[5].parse().unwrap_or(0.0),
            child: fields[6].parse().unwrap_or(0.0),
            slot: fields[7].parse().unwrap_or(0.0),
            client: fields[8].to_string(),
            vhost: fields[9].to_string(),
            request: fields[10..].join(" "),
        });
    }

    Ok(data)
}

fn count_scoreboard(s: &str) -> WorkerCounts {
    let mut c = WorkerCounts::default();
    for ch in s.chars() {
        match ch {
            '_' => c.waiting += 1,
            'S' => c.starting += 1,
            'R' => c.reading += 1,
            'W' => c.sending += 1,
            'K' => c.keepalive += 1,
            'D' => c.dns += 1,
            'C' => c.closing += 1,
            'L' => c.logging += 1,
            'G' => c.graceful += 1,
            'I' => c.idle_cleanup += 1,
            '.' => c.open += 1,
            _ => {}
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"Total Accesses: 12345
Total kBytes: 98765
Uptime: 86400
BusyWorkers: 5
IdleWorkers: 10
Scoreboard: _WWWW_K__...
"#;

    #[test]
    fn test_parse() {
        let d = parse_auto_format(SAMPLE).unwrap();
        assert_eq!(d.total_accesses, Some(12345));
        assert_eq!(d.busy_workers, Some(5));
        assert_eq!(d.worker_counts.sending, 4);
        assert_eq!(d.worker_counts.keepalive, 1);
        assert_eq!(d.worker_counts.waiting, 4);
    }
}
