use std::io::Write;
use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};
use crate::analyzer::{DiagnosisReport, Finding, Severity};
use crate::collector::CollectedData;
use crate::config::Config;
use crate::errors::SourceError;

pub fn print(data: &CollectedData, report: &DiagnosisReport, config: &Config) {
    let color_choice = if config.no_color || !atty::is_atty() {
        ColorChoice::Never
    } else {
        ColorChoice::Auto
    };

    let mut out = StandardStream::stdout(color_choice);

    let hostname = hostname();
    let timestamp = timestamp_now();

    let is_dumb = std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false);

    let (box_h, box_v) = if is_dumb { ("-", "|") } else { ("═", "║") };

    let title = format!(" Apache2 Status  {}  {} ", hostname, timestamp);
    // Use char count for display width (multibyte chars are 1 display col each here)
    let title_display_len = title.chars().count();
    let width = title_display_len + 2;
    let border = box_h.repeat(width);

    set_color(&mut out, Color::Cyan, true);
    let _ = writeln!(out, "{}", border);
    let _ = writeln!(out, "{}{}{}", box_v, title, box_v);
    let _ = writeln!(out, "{}", border);
    reset_color(&mut out);
    let _ = writeln!(out);

    // --- SERVICE ---
    print_section_header(&mut out, "SERVICE");
    if let Some(sc) = &data.systemctl {
        match &sc.data {
            Ok(d) => {
                let color = if d.active_state == "active" && d.sub_state == "running" {
                    Color::Green
                } else {
                    Color::Red
                };
                let _ = write!(out, "  Status : ");
                set_color(&mut out, color, true);
                let _ = write!(out, "{} ({})", d.active_state, d.sub_state);
                reset_color(&mut out);
                if !d.uptime_str.is_empty() {
                    let _ = write!(out, " since {}", d.uptime_str);
                }
                let _ = writeln!(out);
                if let Some(pid) = d.main_pid {
                    let _ = write!(out, "  PID    : {}", pid);
                    if let Some(ps) = &data.ps {
                        if let Ok(ps_data) = &ps.data {
                            let _ = write!(out, "   Workers: {}", ps_data.worker_count);
                            if ps_data.total_rss_kb > 0 {
                                let _ = write!(out, "   RSS: {} MB", ps_data.total_rss_kb / 1024);
                            }
                        }
                    }
                    let _ = writeln!(out);
                }
            }
            Err(e) => {
                let _ = writeln!(out, "  Status : ");
                print_error(&mut out, &format!("{e}"));
            }
        }
    } else if let Some(ps) = &data.ps {
        match &ps.data {
            Ok(d) if d.worker_count > 0 => {
                set_color(&mut out, Color::Green, true);
                let _ = write!(out, "  Status : running (from ps)");
                reset_color(&mut out);
                let _ = writeln!(out, "   Workers: {}", d.worker_count);
            }
            _ => {
                let _ = write!(out, "  Status : ");
                print_error(&mut out, "unknown (systemctl unavailable)");
            }
        }
    }
    let _ = writeln!(out);

    // --- PORTS & CONNECTIONS ---
    print_section_header(&mut out, "PORTS & CONNECTIONS");
    if data.ports.is_empty() {
        let _ = writeln!(out, "  Listening : (none detected)");
    } else {
        let ports_str = data.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
        let _ = writeln!(out, "  Listening : {}", ports_str);
    }
    if let Some(ss) = &data.ss {
        match &ss.data {
            Ok(d) => {
                let _ = writeln!(out, "  Active    : {} established connections", d.established_count);
            }
            Err(e) => {
                let _ = write!(out, "  Active    : ");
                print_error(&mut out, &format!("{e}"));
            }
        }
    }
    let _ = writeln!(out);

    // --- WORKERS ---
    if let Some(ms) = &data.mod_status {
        print_section_header(&mut out, "WORKERS");
        match &ms.data {
            Ok(d) => {
                print_workers(&mut out, d, config);
            }
            Err(SourceError::HttpError(403, _)) => {
                print_error(&mut out, "mod_status returned 403 — not authorized from localhost");
                print_mod_status_hint(&mut out);
            }
            Err(SourceError::HttpError(404, _)) => {
                print_error(&mut out, "mod_status not loaded (404)");
                print_mod_status_hint(&mut out);
            }
            Err(SourceError::NotFound(_)) => {
                print_error(&mut out, "Apache not listening — service is down or wrong port");
            }
            Err(e) => {
                print_error(&mut out, &format!("{e}"));
                if config.hint {
                    print_mod_status_hint(&mut out);
                }
            }
        }
        let _ = writeln!(out);
    }

    // --- RECENT ERRORS ---
    if let Some(el) = &data.error_log {
        let header = match el.data.as_ref() {
            Ok(d) if d.source == "journalctl" => "RECENT ERRORS  (journalctl: apache2.service)",
            _ => "RECENT ERRORS  (last 50 lines of error.log)",
        };
        print_section_header(&mut out, header);
        match &el.data {
            Ok(d) => {
                if d.lines.is_empty() {
                    set_color(&mut out, Color::Green, false);
                    let _ = writeln!(out, "  (no entries)");
                    reset_color(&mut out);
                } else {
                    print_error_log_summary(&mut out, &d.lines);
                    if config.verbose {
                        let _ = writeln!(out);
                        for line in &d.lines {
                            let _ = writeln!(out, "  {}", line);
                        }
                    }
                }
            }
            Err(e) => {
                print_error(&mut out, &format!("{e}"));
            }
        }
        let _ = writeln!(out);
    }

    // --- DIAGNOSIS ---
    print_section_header(&mut out, "DIAGNOSIS");
    if report.findings.is_empty() {
        set_color(&mut out, Color::Green, true);
        let _ = writeln!(out, "  No issues detected.");
        reset_color(&mut out);
    } else {
        for finding in &report.findings {
            print_finding(&mut out, finding);
        }
    }
    let _ = writeln!(out);

    // --- DATA SOURCES ---
    print_section_header(&mut out, "DATA SOURCES");

    let sources: &[(&str, Option<u64>, Option<&SourceError>)] = &[
        ("mod_status", data.mod_status.as_ref().map(|r| r.duration_ms),
            data.mod_status.as_ref().and_then(|r| r.data.as_ref().err())),
        ("systemctl",  data.systemctl.as_ref().map(|r| r.duration_ms),
            data.systemctl.as_ref().and_then(|r| r.data.as_ref().err())),
        ("ps",         data.ps.as_ref().map(|r| r.duration_ms),
            data.ps.as_ref().and_then(|r| r.data.as_ref().err())),
        ("ss",         data.ss.as_ref().map(|r| r.duration_ms),
            data.ss.as_ref().and_then(|r| r.data.as_ref().err())),
        // error_log is handled separately below (shows resolved path)
    ];

    for (name, dur, err) in sources {
        match (dur, err) {
            (None, _) => {
                let _ = writeln!(out, "  - {:<14} (skipped)", name);
            }
            (Some(ms), None) => {
                set_color(&mut out, Color::Green, true);
                let _ = write!(out, "  ✓ {:<14}", name);
                reset_color(&mut out);
                let _ = writeln!(out, " ({}ms)", ms);
            }
            (Some(ms), Some(e)) => {
                set_color(&mut out, Color::Red, true);
                let _ = write!(out, "  ✗ {:<14}", name);
                reset_color(&mut out);
                let _ = writeln!(out, " ({ms}ms) — {e}");
            }
        }
    }

    // error_log: show the resolved path (or journalctl) so the user can verify it
    match &data.error_log {
        None => {
            let _ = writeln!(out, "  - {:<14} (skipped)", "error_log");
        }
        Some(r) => {
            let path_label = r.data.as_ref()
                .map(|d| d.path.as_str())
                .unwrap_or("?");
            let ms = r.duration_ms;
            match r.data.as_ref() {
                Ok(_) => {
                    set_color(&mut out, Color::Green, true);
                    let _ = write!(out, "  ✓ {:<14}", "error_log");
                    reset_color(&mut out);
                    let _ = writeln!(out, " ({ms}ms)  {path_label}");
                }
                Err(e) => {
                    set_color(&mut out, Color::Red, true);
                    let _ = write!(out, "  ✗ {:<14}", "error_log");
                    reset_color(&mut out);
                    let _ = writeln!(out, " ({ms}ms) — {e}  [{path_label}]");
                }
            }
        }
    }

    let _ = writeln!(out);
}

fn print_workers(out: &mut StandardStream, d: &crate::collector::mod_status::ModStatusData, config: &crate::config::Config) {
    let wc = &d.worker_counts;
    let busy = d.busy_workers.unwrap_or(0);
    let idle = d.idle_workers.unwrap_or(0);
    let total = (busy + idle).max(1);

    // Read system load for context-aware highlighting
    let (load1, cpu_count) = system_load();

    // Thresholds derived from system state:
    // - sending critical: >60% of workers busy AND system load > 70% of CPU count
    // - sending warning:  >50% of workers busy (regardless of load)
    // - keepalive warning: >40% of total (tying up slots without doing real work)
    // - idle=0: always critical
    let sending_pct = wc.sending as f32 / total as f32;
    let keepalive_pct = wc.keepalive as f32 / total as f32;
    let load_high = load1 > cpu_count as f32 * 0.7;

    // State rows: (char, label, count, description, severity)
    // 0=ok  1=warn(yellow)  2=crit(red)
    let rows: &[(&str, &str, u32, &str, u8)] = &[
        ("_", "Waiting",    wc.waiting,     "idle, ready for next request",
            if idle == 0 { 2 } else { 0 }),
        ("W", "Sending",    wc.sending,     "writing response to client",
            if sending_pct > 0.6 && load_high { 2 } else if sending_pct > 0.5 { 1 } else { 0 }),
        ("K", "Keepalive",  wc.keepalive,   "connection kept alive (no active request)",
            if keepalive_pct > 0.4 { 1 } else { 0 }),
        ("R", "Reading",    wc.reading,     "reading client request headers",        0),
        ("D", "DNS",        wc.dns,         "waiting for DNS lookup",
            if wc.dns > 0 { 1 } else { 0 }),
        ("S", "Starting",   wc.starting,    "graceful start in progress",            0),
        ("C", "Closing",    wc.closing,     "closing connection",                    0),
        ("L", "Logging",    wc.logging,     "writing to access log",                 0),
        ("G", "Graceful",   wc.graceful,    "gracefully finishing (old generation)", 0),
        ("I", "Idle clean", wc.idle_cleanup,"idle cleanup of worker",                0),
    ];

    // Print non-zero rows (always show Waiting and Sending)
    for &(ch, label, count, desc, sev) in rows {
        let always_show = label == "Waiting" || label == "Sending";
        if count == 0 && !always_show { continue; }

        let color = match sev {
            2 => Some(Color::Red),
            1 => Some(Color::Yellow),
            _ => None,
        };

        let _ = write!(out, "  [{}] {:<11} ", ch, label);
        if let Some(c) = color {
            set_color(out, c, true);
        }
        let _ = write!(out, "{:>4}", count);
        if color.is_some() {
            reset_color(out);
        }
        let _ = write!(out, "  {}", desc);
        if sev == 2 && count > 0 {
            set_color(out, Color::Red, true);
            let _ = write!(out, "  !");
            reset_color(out);
        } else if sev == 1 && count > 0 {
            set_color(out, Color::Yellow, false);
            let _ = write!(out, "  ▲");
            reset_color(out);
        }
        let _ = writeln!(out);
    }

    // Summary line
    let _ = write!(out, "  ─────────────────────────────────────────────────────────────\n");
    let sat_pct = busy as f32 / total as f32 * 100.0;
    let sat_color = if sat_pct > 90.0 { Some(Color::Red) } else if sat_pct > 70.0 { Some(Color::Yellow) } else { None };

    let _ = write!(out, "  total: {:>3}", total);
    let _ = write!(out, "  ·  busy: ");
    if let Some(c) = sat_color { set_color(out, c, true); }
    let _ = write!(out, "{} ({:.0}%)", busy, sat_pct);
    if sat_color.is_some() { reset_color(out); }
    let _ = write!(out, "  ·  idle: {}", idle);
    if let Some(uptime) = d.uptime_secs {
        let _ = write!(out, "  ·  up: {}", format_duration(uptime));
    }
    if let Some(acc) = d.total_accesses {
        let _ = write!(out, "  ·  accesses: {}", acc);
    }
    let _ = writeln!(out);

    if config.verbose && !d.scoreboard.is_empty() {
        // Wrap the scoreboard at 64 chars per line for readability
        let sb = &d.scoreboard;
        let _ = write!(out, "  scoreboard:");
        for (i, ch) in sb.chars().enumerate() {
            if i % 64 == 0 { let _ = write!(out, "\n    "); }
            let _ = write!(out, "{}", ch);
        }
        let _ = writeln!(out);
    }
}

/// Returns (load_1min, cpu_count) from /proc
fn system_load() -> (f32, usize) {
    let load = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f32>().ok())
        .unwrap_or(0.0);
    let cpus = std::fs::read_to_string("/proc/cpuinfo")
        .map(|s| s.lines().filter(|l| l.starts_with("processor")).count())
        .unwrap_or(1)
        .max(1);
    (load, cpus)
}

fn print_error_log_summary(out: &mut StandardStream, lines: &[String]) {
    use std::collections::HashMap;

    let patterns: &[(&str, &str)] = &[
        (r"\[warn\]",  "[warn]"),
        (r"\[error\]", "[error]"),
        (r"\[crit\]",  "[crit]"),
        (r"\[emerg\]", "[emerg]"),
    ];

    let mut matched = false;
    for (pat, label) in patterns {
        let re = regex::Regex::new(pat).unwrap();
        // Count unique message patterns
        let mut counts: HashMap<String, usize> = HashMap::new();
        for line in lines {
            if re.is_match(line) {
                // Extract message after the bracket section
                let msg = extract_log_message(line);
                *counts.entry(msg).or_insert(0) += 1;
            }
        }
        for (msg, count) in &counts {
            matched = true;
            let color = match *label {
                "[error]" | "[crit]" | "[emerg]" => Color::Red,
                "[warn]" => Color::Yellow,
                _ => Color::White,
            };
            set_color(out, color, false);
            let _ = write!(out, "  {}", label);
            reset_color(out);
            let _ = writeln!(out, " {} occurrence{}: {}", count, if *count == 1 { "" } else { "s" }, truncate(msg, 80));
        }
    }

    if !matched {
        let _ = writeln!(out, "  {} entries (no errors/warnings)", lines.len());
    }
}

fn extract_log_message(line: &str) -> String {
    // Apache error log format: [timestamp] [module:level] [pid N] message
    // Find the message after the last ']'
    if let Some(pos) = line.rfind(']') {
        line[pos + 1..].trim().to_string()
    } else {
        truncate(line, 80).to_string()
    }
}

fn print_finding(out: &mut StandardStream, f: &Finding) {
    let (sym, color) = match f.severity {
        Severity::Info     => ("ℹ", Color::Cyan),
        Severity::Warning  => ("⚠", Color::Yellow),
        Severity::Critical => ("✗", Color::Red),
    };
    set_color(out, color, true);
    let _ = write!(out, "  {} ", sym);
    reset_color(out);
    let _ = writeln!(out, "{}", f.message);
    let _ = writeln!(out, "    → {}", f.suggestion);
}

fn print_section_header(out: &mut StandardStream, title: &str) {
    set_color(out, Color::White, true);
    let _ = writeln!(out, "[{}]", title);
    reset_color(out);
}

fn print_error(out: &mut StandardStream, msg: &str) {
    set_color(out, Color::Red, false);
    let _ = writeln!(out, "{}", msg);
    reset_color(out);
}

fn print_mod_status_hint(out: &mut StandardStream) {
    set_color(out, Color::Yellow, false);
    let _ = writeln!(out, "  Hint: To enable mod_status, run:");
    let _ = writeln!(out, "    a2enmod status");
    let _ = writeln!(out, "    Then add to your vhost or apache2.conf:");
    let _ = writeln!(out, "    <Location /server-status>");
    let _ = writeln!(out, "      SetHandler server-status");
    let _ = writeln!(out, "      Require local");
    let _ = writeln!(out, "    </Location>");
    let _ = writeln!(out, "    Also add: ExtendedStatus On");
    let _ = writeln!(out, "    Then: systemctl reload apache2");
    reset_color(out);
}

fn set_color(out: &mut StandardStream, color: Color, bold: bool) {
    let _ = out.set_color(ColorSpec::new().set_fg(Some(color)).set_bold(bold));
}

fn reset_color(out: &mut StandardStream) {
    let _ = out.reset();
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn timestamp_now() -> String {
    // Read from /proc/driver/rtc or just use a simple approach
    // We'll format using the system clock
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_unix_ts(secs)
}

fn format_unix_ts(ts: u64) -> String {
    // Very minimal ISO-ish timestamp without chrono
    // We delegate to `date` command for simplicity (it's always available)
    std::process::Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| format!("t={ts}"))
}

pub fn format_duration(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins}m {}s", secs % 60);
    }
    let hours = mins / 60;
    if hours < 24 {
        return format!("{hours}h {}m", mins % 60);
    }
    let days = hours / 24;
    format!("{days}d {}h", hours % 24)
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max { s } else { &s[..max] }
}

mod atty {
    pub fn is_atty() -> bool {
        // Check if stdout is a terminal via /proc/self/fd/1 -> character device
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata("/proc/self/fd/1")
            .map(|m| m.file_type().is_char_device())
            .unwrap_or(false)
    }
}
