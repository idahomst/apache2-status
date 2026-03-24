use std::time::Duration;
use crate::errors::SourceError;
use crate::collector::ps::run_with_timeout;

#[derive(Debug, Clone, Default)]
pub struct SystemctlData {
    pub active_state: String,   // "active", "inactive", "failed", etc.
    pub sub_state: String,      // "running", "dead", etc.
    pub main_pid: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub uptime_str: String,
    pub journal_lines: Vec<String>,
    pub raw: String,
}

pub fn collect(timeout: Duration) -> Result<SystemctlData, SourceError> {
    let output = run_with_timeout(
        std::process::Command::new("systemctl")
            .args(["status", "apache2", "--no-pager", "--lines=5"]),
        timeout,
    )?;

    parse_systemctl_output(&output)
}

pub fn parse_systemctl_output_pub(text: &str) -> Result<SystemctlData, SourceError> {
    parse_systemctl_output(text)
}

fn parse_systemctl_output(text: &str) -> Result<SystemctlData, SourceError> {
    let mut data = SystemctlData { raw: text.to_string(), ..Default::default() };

    for line in text.lines() {
        let trimmed = line.trim();

        // Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 3 days ago
        if let Some(rest) = trimmed.strip_prefix("Active:") {
            let rest = rest.trim();
            // Extract state in format "state (substate)"
            if let (Some(start), Some(end)) = (rest.find('('), rest.find(')')) {
                data.sub_state = rest[start + 1..end].to_string();
            }
            if let Some(first) = rest.split_whitespace().next() {
                data.active_state = first.to_string();
            }
            // Extract uptime string after "; "
            if let Some(pos) = rest.rfind(';') {
                data.uptime_str = rest[pos + 1..].trim()
                    .trim_end_matches(" ago")
                    .to_string();
            }
            // Parse uptime into seconds (best effort)
            data.uptime_secs = parse_uptime_str(&data.uptime_str);
        }

        // Main PID: 1234 (apache2)
        if let Some(rest) = trimmed.strip_prefix("Main PID:") {
            if let Some(pid_str) = rest.split_whitespace().next() {
                data.main_pid = pid_str.parse().ok();
            }
        }
    }

    // Collect journal lines (lines that look like log entries)
    for line in text.lines() {
        let t = line.trim();
        // Journal lines typically start with a date like "Jan 01" or contain apache2 refs
        if t.contains("apache2") && (t.contains("[warn]") || t.contains("[error]") ||
            t.contains("[notice]") || t.contains("[crit]")) {
            data.journal_lines.push(t.to_string());
        }
    }

    Ok(data)
}

/// Parse strings like "3 days 4h", "5min", "2h 30min" into seconds (best effort).
fn parse_uptime_str(s: &str) -> Option<u64> {
    let mut total = 0u64;
    let re = regex::Regex::new(r"(\d+)\s*(day|h|min|s|week)").ok()?;
    for cap in re.captures_iter(s) {
        let n: u64 = cap[1].parse().unwrap_or(0);
        total += match &cap[2] {
            "week" => n * 604800,
            "day"  => n * 86400,
            "h"    => n * 3600,
            "min"  => n * 60,
            "s"    => n,
            _      => 0,
        };
    }
    if total > 0 { Some(total) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_systemctl() {
        let sample = r#"● apache2.service - The Apache HTTP Server
     Loaded: loaded (/lib/systemd/system/apache2.service; enabled)
     Active: active (running) since Mon 2026-01-01 10:00:00 UTC; 3 days 4h ago
    Main PID: 1234 (apache2)
   Jan 01 10:00:01 host apache2[1234]: [notice] Apache/2.4.57 configured
"#;
        let d = parse_systemctl_output(sample).unwrap();
        assert_eq!(d.active_state, "active");
        assert_eq!(d.sub_state, "running");
        assert_eq!(d.main_pid, Some(1234));
    }

    #[test]
    fn test_parse_uptime() {
        assert_eq!(parse_uptime_str("3 days 4h"), Some(3 * 86400 + 4 * 3600));
        assert_eq!(parse_uptime_str("5min"), Some(300));
    }
}
