use regex::Regex;
use crate::collector::CollectedData;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Info     => write!(f, "INFO"),
            Severity::Warning  => write!(f, "WARN"),
            Severity::Critical => write!(f, "CRIT"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub message: String,
    pub suggestion: String,
}

#[derive(Debug, Default)]
pub struct DiagnosisReport {
    pub backend_suspect: bool,
    pub findings: Vec<Finding>,
}

pub fn analyze(data: &CollectedData) -> DiagnosisReport {
    let mut report = DiagnosisReport::default();

    check_service_state(data, &mut report);
    check_mod_status(data, &mut report);
    check_error_log(data, &mut report);
    check_process_count(data, &mut report);

    // Determine backend_suspect
    report.backend_suspect = report.findings.iter().any(|f| {
        matches!(f.severity, Severity::Warning | Severity::Critical)
    });

    report
}

fn check_service_state(data: &CollectedData, report: &mut DiagnosisReport) {
    if let Some(sc) = &data.systemctl {
        match &sc.data {
            Ok(d) => {
                if d.active_state != "active" || d.sub_state != "running" {
                    report.findings.push(Finding {
                        severity: Severity::Critical,
                        message: format!("Apache2 service is {} ({})", d.active_state, d.sub_state),
                        suggestion: "Run: systemctl start apache2".into(),
                    });
                }
            }
            Err(e) => {
                report.findings.push(Finding {
                    severity: Severity::Warning,
                    message: format!("Could not get service state: {e}"),
                    suggestion: "Check that apache2 is installed and systemctl is available".into(),
                });
            }
        }
    } else if let Some(ps) = &data.ps {
        // systemctl was skipped but ps was run — use ps as evidence
        if let Ok(ps_data) = &ps.data {
            if ps_data.worker_count == 0 {
                report.findings.push(Finding {
                    severity: Severity::Critical,
                    message: "No apache2 processes found".into(),
                    suggestion: "Run: systemctl start apache2".into(),
                });
            }
        }
    }
}

fn check_mod_status(data: &CollectedData, report: &mut DiagnosisReport) {
    let Some(ms) = &data.mod_status else { return };
    let Ok(ms_data) = &ms.data else { return };

    let busy = ms_data.busy_workers.unwrap_or(0);
    let idle = ms_data.idle_workers.unwrap_or(0);
    let total = busy + idle;
    let wc = &ms_data.worker_counts;

    // H7: Worker saturation
    if total > 0 {
        let saturation = busy as f32 / total as f32;
        if saturation > 0.90 {
            report.findings.push(Finding {
                severity: Severity::Critical,
                message: format!(
                    "Worker saturation: {busy}/{total} workers busy ({:.0}%)",
                    saturation * 100.0
                ),
                suggestion: "Increase MaxRequestWorkers in apache2 config or investigate slow requests".into(),
            });
        }
    }

    // H1: High sender ratio with long duration
    if busy > 0 {
        let sending_ratio = wc.sending as f32 / busy as f32;
        let long_senders = ms_data.requests.iter()
            .filter(|r| r.mode == 'W' && r.ss > 5)
            .count();
        if sending_ratio > 0.60 && long_senders > 0 {
            report.findings.push(Finding {
                severity: Severity::Warning,
                message: format!(
                    "High sender ratio: {} of {} busy workers in 'W' (Sending) state, {} with >5s duration",
                    wc.sending, busy, long_senders
                ),
                suggestion: "Possible backend slowdown (database, upstream proxy). Check DB connections and upstream latency.".into(),
            });
        }
    }

    // H2: DNS lookup workers
    if wc.dns > 0 {
        report.findings.push(Finding {
            severity: Severity::Warning,
            message: format!("{} worker(s) stuck in DNS lookup (D state)", wc.dns),
            suggestion: "Disable HostnameLookups in apache2.conf (set to Off) to avoid reverse DNS lookups".into(),
        });
    }

    // H3: Request pile-up on same URL
    let mut url_counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for req in &ms_data.requests {
        if req.mode == 'W' || req.mode == 'R' {
            *url_counts.entry(req.request.as_str()).or_insert(0) += 1;
        }
    }
    for (url, count) in &url_counts {
        if *count > 5 {
            let short_url = if url.len() > 60 { &url[..60] } else { url };
            report.findings.push(Finding {
                severity: Severity::Warning,
                message: format!("{count} workers piling up on same endpoint: {short_url}"),
                suggestion: "This endpoint may be slow or blocking; investigate its backend dependency.".into(),
            });
        }
    }
}

fn check_error_log(data: &CollectedData, report: &mut DiagnosisReport) {
    let Some(el) = &data.error_log else { return };
    let Ok(el_data) = &el.data else { return };

    let patterns: &[(&str, &str, Severity)] = &[
        (r"(?i)can'?t connect to (mysql|mariadb)", "MySQL/MariaDB connection failure in error.log", Severity::Critical),
        (r"(?i)SQLSTATE|PDO.*Exception|mysqli.*error", "PHP database error in error.log", Severity::Warning),
        (r"(?i)upstream timed out", "Upstream proxy timeout in error.log", Severity::Warning),
        (r"(?i)mod_fcgid: read data timeout", "FastCGI (mod_fcgid) read timeout", Severity::Warning),
        (r"(?i)mod_proxy: error reading", "mod_proxy error reading from backend", Severity::Warning),
        (r"(?i)AH01630|Connection refused.*:3306", "Database port 3306 connection refused", Severity::Critical),
        (r"(?i)Connection refused.*:5432", "PostgreSQL port 5432 connection refused", Severity::Critical),
        (r"(?i)Connection refused.*:6379", "Redis port 6379 connection refused", Severity::Warning),
        (r"(?i)Connection refused.*:11211", "Memcached port 11211 connection refused", Severity::Warning),
        (r"(?i)Connection refused.*:27017", "MongoDB port 27017 connection refused", Severity::Warning),
    ];

    for (pattern, label, severity) in patterns {
        let re = match Regex::new(pattern) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let matches: Vec<&str> = el_data.lines.iter()
            .filter(|l| re.is_match(l))
            .map(|l| l.as_str())
            .collect();
        if !matches.is_empty() {
            let count = matches.len();
            report.findings.push(Finding {
                severity: severity.clone(),
                message: format!("{label} ({count} occurrence{})", if count == 1 { "" } else { "s" }),
                suggestion: "Check the relevant backend service and connection configuration.".into(),
            });
        }
    }

    // Generic error/warn counts
    let error_count = el_data.lines.iter().filter(|l| l.contains("[error]")).count();
    let warn_count  = el_data.lines.iter().filter(|l| l.contains("[warn]")).count();
    let crit_count  = el_data.lines.iter().filter(|l| l.contains("[crit]") || l.contains("[emerg]")).count();

    if crit_count > 0 {
        report.findings.push(Finding {
            severity: Severity::Critical,
            message: format!("{crit_count} critical/emergency log entries in recent error.log"),
            suggestion: "Review /var/log/apache2/error.log immediately".into(),
        });
    } else if error_count > 5 {
        report.findings.push(Finding {
            severity: Severity::Warning,
            message: format!("{error_count} error entries in last 50 lines of error.log"),
            suggestion: "Review /var/log/apache2/error.log for recurring issues".into(),
        });
    }

    if warn_count > 0 {
        report.findings.push(Finding {
            severity: Severity::Info,
            message: format!("{warn_count} warning entries in last 50 lines of error.log"),
            suggestion: "Review warnings in /var/log/apache2/error.log".into(),
        });
    }
}

fn check_process_count(data: &CollectedData, report: &mut DiagnosisReport) {
    let Some(ps) = &data.ps else { return };
    let Ok(ps_data) = &ps.data else { return };
    // Only report missing processes if systemctl didn't already report it stopped
    let systemctl_already_flagged = data.systemctl
        .as_ref()
        .and_then(|r| r.data.as_ref().ok())
        .map(|d| d.active_state != "active")
        .unwrap_or(false);
    if ps_data.worker_count == 0 && !systemctl_already_flagged {
        report.findings.push(Finding {
            severity: Severity::Critical,
            message: "No apache2 processes found in process list".into(),
            suggestion: "Run: systemctl start apache2".into(),
        });
    }
}
