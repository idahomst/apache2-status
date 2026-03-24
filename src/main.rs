#![allow(dead_code)]
mod analyzer;
mod collector;
mod config;
mod errors;
mod formatter;

use clap::Parser;
use config::Config;

fn main() {
    let config = Config::parse();

    // Collect data from all sources concurrently
    let data = collector::run_all(&config);

    // Analyze
    let report = analyzer::analyze(&data);

    // Format and print
    if config.is_json() {
        formatter::json::print(&data, &report);
    } else {
        formatter::human::print(&data, &report, &config);
    }

    // Determine exit code
    let exit_code = determine_exit_code(&data, &report);
    std::process::exit(exit_code);
}

fn determine_exit_code(data: &collector::CollectedData, report: &analyzer::DiagnosisReport) -> i32 {
    use analyzer::Severity;

    // Exit 3: Apache not running
    let apache_running = data.systemctl
        .as_ref()
        .and_then(|r| r.data.as_ref().ok())
        .map(|d| d.active_state == "active" && d.sub_state == "running")
        .or_else(|| {
            data.ps.as_ref()
                .and_then(|r| r.data.as_ref().ok())
                .map(|d| d.worker_count > 0)
        })
        .unwrap_or(false);

    if !apache_running {
        let definitely_stopped = report.findings.iter().any(|f| {
            matches!(f.severity, Severity::Critical) && (
                f.message.contains("not running")
                || f.message.contains("not found")
                || f.message.contains("inactive")
                || f.message.contains("failed")
                || f.message.contains("No apache2 processes")
            )
        });
        if definitely_stopped {
            return 3;
        }
    }

    // Count sources that were requested and failed
    let enabled_and_failed = [
        data.mod_status.as_ref().map(|r| !r.data.is_ok()),
        data.systemctl.as_ref().map(|r| !r.data.is_ok()),
        data.ps.as_ref().map(|r| !r.data.is_ok()),
        data.ss.as_ref().map(|r| !r.data.is_ok()),
        data.error_log.as_ref().map(|r| !r.data.is_ok()),
    ];

    let enabled: Vec<bool> = enabled_and_failed.iter().filter_map(|x| *x).collect();
    let failed_count = enabled.iter().filter(|&&f| f).count();

    if !enabled.is_empty() && failed_count == enabled.len() {
        2
    } else if failed_count > 0 {
        1
    } else {
        0
    }
}
