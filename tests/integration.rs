/// Integration tests using fixture files from tests/fixtures/.
///
/// Each test targets a specific parser in isolation — no real system calls,
/// no Apache required. The fixture files document the exact output format
/// expected from each data source.

// Make internal modules accessible for testing
use apache2_status::collector::error_log::{collect_from_path, scan_config_for_error_log_pub};
use apache2_status::collector::mod_status::parse_auto_format_pub;
use apache2_status::collector::ps::is_apache2_exe;
use apache2_status::collector::systemctl::parse_systemctl_output_pub;

const FIXTURES: &str = "tests/fixtures";

// ---------------------------------------------------------------------------
// mod_status parser
// ---------------------------------------------------------------------------

#[test]
fn mod_status_parses_busy_idle_workers() {
    let input = std::fs::read_to_string(format!("{FIXTURES}/server-status-auto.txt")).unwrap();
    let data = parse_auto_format_pub(&input).unwrap();
    assert_eq!(data.busy_workers, Some(3));
    assert_eq!(data.idle_workers, Some(47));
}

#[test]
fn mod_status_parses_uptime_and_accesses() {
    let input = std::fs::read_to_string(format!("{FIXTURES}/server-status-auto.txt")).unwrap();
    let data = parse_auto_format_pub(&input).unwrap();
    assert_eq!(data.uptime_secs, Some(6300));
    assert_eq!(data.total_accesses, Some(22));
    assert_eq!(data.total_kbytes, Some(16));
}

#[test]
fn mod_status_counts_scoreboard_correctly() {
    let input = std::fs::read_to_string(format!("{FIXTURES}/server-status-auto.txt")).unwrap();
    let data = parse_auto_format_pub(&input).unwrap();
    let wc = &data.worker_counts;
    // Scoreboard: __W_K_W___________W_____...
    assert_eq!(wc.sending, 3);
    assert_eq!(wc.keepalive, 1);
    assert!(wc.waiting >= 40); // lots of idle slots
}

// ---------------------------------------------------------------------------
// systemctl parser
// ---------------------------------------------------------------------------

#[test]
fn systemctl_detects_running_service() {
    let input = std::fs::read_to_string(format!("{FIXTURES}/systemctl-status.txt")).unwrap();
    let data = parse_systemctl_output_pub(&input).unwrap();
    assert_eq!(data.active_state, "active");
    assert_eq!(data.sub_state, "running");
    assert_eq!(data.main_pid, Some(925505));
}

#[test]
fn systemctl_detects_stopped_service() {
    let input = std::fs::read_to_string(format!("{FIXTURES}/systemctl-status-stopped.txt")).unwrap();
    let data = parse_systemctl_output_pub(&input).unwrap();
    assert_eq!(data.active_state, "inactive");
    assert_eq!(data.sub_state, "dead");
}

#[test]
fn systemctl_parses_uptime_string() {
    let input = std::fs::read_to_string(format!("{FIXTURES}/systemctl-status.txt")).unwrap();
    let data = parse_systemctl_output_pub(&input).unwrap();
    // "1h 45min ago" → should be non-zero
    assert!(data.uptime_secs.unwrap_or(0) > 0);
}

// ---------------------------------------------------------------------------
// ps / process detection
// ---------------------------------------------------------------------------

#[test]
fn ps_exe_matcher_accepts_apache2_binary() {
    assert!(is_apache2_exe("/usr/sbin/apache2"));
    assert!(is_apache2_exe("apache2"));
    assert!(is_apache2_exe("/usr/sbin/httpd"));
}

#[test]
fn ps_exe_matcher_rejects_htcacheclean() {
    // htcacheclean has "apache2" in its *arguments*, not its binary name
    assert!(!is_apache2_exe("/usr/bin/htcacheclean"));
    assert!(!is_apache2_exe("htcacheclean"));
}

#[test]
fn ps_fixture_contains_three_apache2_processes() {
    let content = std::fs::read_to_string(format!("{FIXTURES}/ps-aux.txt")).unwrap();
    // Replicate the filter logic from collect_from_ps
    let count = content
        .lines()
        .filter(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.len() >= 11 && is_apache2_exe(fields[10])
        })
        .count();
    assert_eq!(count, 3);
}

// ---------------------------------------------------------------------------
// error log reader
// ---------------------------------------------------------------------------

#[test]
fn error_log_reads_last_lines_from_fixture() {
    let data = collect_from_path(format!("{FIXTURES}/error.log").as_str()).unwrap();
    assert_eq!(data.lines.len(), 6);
    assert_eq!(data.source, "file");
}

#[test]
fn error_log_detects_upstream_timeout() {
    let data = collect_from_path(format!("{FIXTURES}/error.log").as_str()).unwrap();
    let has_timeout = data.lines.iter().any(|l| l.contains("upstream timed out"));
    assert!(has_timeout);
}

#[test]
fn error_log_detects_fcgid_timeout() {
    let data = collect_from_path(format!("{FIXTURES}/error.log").as_str()).unwrap();
    let has_fcgid = data.lines.iter().any(|l| l.contains("mod_fcgid"));
    assert!(has_fcgid);
}

// ---------------------------------------------------------------------------
// ErrorLog path detection from apache2.conf
// ---------------------------------------------------------------------------

#[test]
fn config_parser_finds_global_error_log() {
    use std::collections::HashMap;
    let mut vars = HashMap::new();
    vars.insert("APACHE_LOG_DIR".to_string(), "/var/log/apache2".to_string());

    let path = scan_config_for_error_log_pub(
        &format!("{FIXTURES}/apache2.conf"),
        &vars,
        0,
    );
    assert_eq!(path, Some("/var/log/apache2/error.log".to_string()));
}

#[test]
fn config_parser_ignores_vhost_error_log() {
    use std::collections::HashMap;
    let mut vars = HashMap::new();
    vars.insert("APACHE_LOG_DIR".to_string(), "/var/log/apache2".to_string());

    let path = scan_config_for_error_log_pub(
        &format!("{FIXTURES}/apache2.conf"),
        &vars,
        0,
    ).unwrap();
    // Must be the global one, not the vhost one
    assert!(!path.contains("vhost"));
}
