use std::fs;
use std::io::Read;
use std::time::Duration;
use crate::errors::SourceError;

#[derive(Debug, Clone, Default)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub rss_kb: u64,
    pub cpu_percent: f32,
    /// Process start time as seconds since boot
    pub start_secs_since_boot: u64,
    pub cmdline: String,
}

#[derive(Debug, Clone, Default)]
pub struct PsData {
    pub processes: Vec<ProcessInfo>,
    pub worker_count: usize,
    pub total_rss_kb: u64,
    /// Approximate uptime of master process in seconds
    pub master_uptime_secs: Option<u64>,
}

/// Try /proc first (works as root and gives richer data), fall back to `ps aux`.
pub fn collect(timeout: Duration) -> Result<PsData, SourceError> {
    let result = collect_from_proc();
    match result {
        Ok(d) if !d.processes.is_empty() => Ok(d),
        _ => collect_from_ps(timeout),
    }
}

/// Read apache2 process info directly from /proc/<pid>/stat and /proc/<pid>/status.
pub fn collect_from_proc() -> Result<PsData, SourceError> {
    let pids = apache2_pids_from_proc()?;
    if pids.is_empty() {
        return Ok(PsData::default());
    }

    let uptime_secs = system_uptime_secs();
    let clock_ticks = clock_ticks_per_sec() as u64;
    let now_secs = uptime_secs;

    let mut processes = Vec::new();
    let mut total_rss_kb: u64 = 0;

    for pid in &pids {
        let stat = match read_proc_stat(*pid) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let status = read_proc_status(*pid).unwrap_or_default();
        let cmdline = read_proc_cmdline(*pid).unwrap_or_default();
        let rss_kb = status.rss_kb;
        total_rss_kb += rss_kb;

        // start_time is in clock ticks since boot
        let start_secs = stat.start_time / clock_ticks;
        // utime + stime in clock ticks
        let cpu_ticks = stat.utime + stat.stime;
        let wall_secs = now_secs.saturating_sub(start_secs).max(1);
        let cpu_percent = (cpu_ticks as f32 / clock_ticks as f32 / wall_secs as f32) * 100.0;

        processes.push(ProcessInfo {
            pid: *pid,
            ppid: stat.ppid,
            rss_kb,
            cpu_percent,
            start_secs_since_boot: start_secs,
            cmdline,
        });
    }

    // Master process = the one whose ppid is not another apache2 pid
    let apache_pid_set: std::collections::HashSet<u32> = pids.iter().cloned().collect();
    let master = processes
        .iter()
        .find(|p| !apache_pid_set.contains(&p.ppid))
        .cloned();

    let master_uptime = master.map(|m| {
        now_secs.saturating_sub(m.start_secs_since_boot)
    });

    let worker_count = processes.len();

    Ok(PsData {
        processes,
        worker_count,
        total_rss_kb,
        master_uptime_secs: master_uptime,
    })
}

/// Returns list of PIDs whose cmdline contains "apache2".
pub fn apache2_pids_from_proc() -> Result<Vec<u32>, SourceError> {
    let mut pids = Vec::new();
    let entries = fs::read_dir("/proc").map_err(|e| SourceError::Io(e.to_string()))?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let name = fname.to_string_lossy();
        let Ok(pid) = name.parse::<u32>() else { continue };
        // Check /proc/<pid>/comm first (fast)
        let comm_path = format!("/proc/{}/comm", pid);
        if let Ok(comm) = fs::read_to_string(&comm_path) {
            if comm.trim() == "apache2" {
                pids.push(pid);
                continue;
            }
        }
        // Fall back: check first cmdline arg (the executable path)
        let cmdline_path = format!("/proc/{}/cmdline", pid);
        if let Ok(cmdline) = fs::read_to_string(&cmdline_path) {
            // cmdline is NUL-separated; first field is the exe path
            let exe = cmdline.split('\0').next().unwrap_or("");
            if is_apache2_exe(exe) {
                pids.push(pid);
            }
        }
    }
    Ok(pids)
}

struct ProcStat {
    ppid: u32,
    utime: u64,
    stime: u64,
    start_time: u64,
}

fn read_proc_stat(pid: u32) -> Result<ProcStat, SourceError> {
    let content = fs::read_to_string(format!("/proc/{}/stat", pid))?;
    // Format: pid (comm) state ppid ... utime(14) stime(15) ... starttime(22)
    // comm can contain spaces and parens, find last ')'
    let after_comm = content.rfind(')').ok_or_else(|| SourceError::ParseError("stat".into()))? + 2;
    let fields: Vec<&str> = content[after_comm..].split_whitespace().collect();
    // fields[0]=state, [1]=ppid, ... [11]=utime, [12]=stime, [19]=starttime
    if fields.len() < 20 {
        return Err(SourceError::ParseError("stat too short".into()));
    }
    Ok(ProcStat {
        ppid: fields[1].parse().unwrap_or(0),
        utime: fields[11].parse().unwrap_or(0),
        stime: fields[12].parse().unwrap_or(0),
        start_time: fields[19].parse().unwrap_or(0),
    })
}

#[derive(Default)]
struct ProcStatus {
    rss_kb: u64,
}

fn read_proc_status(pid: u32) -> Result<ProcStatus, SourceError> {
    let content = fs::read_to_string(format!("/proc/{}/status", pid))?;
    let mut s = ProcStatus::default();
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            s.rss_kb = rest.split_whitespace().next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    Ok(s)
}

fn read_proc_cmdline(pid: u32) -> Result<String, SourceError> {
    let mut buf = Vec::new();
    fs::File::open(format!("/proc/{}/cmdline", pid))
        .and_then(|mut f| f.read_to_end(&mut buf))?;
    Ok(buf.split(|&b| b == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_string())
}

fn system_uptime_secs() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0)
}

fn clock_ticks_per_sec() -> u64 {
    // POSIX: sysconf(_SC_CLK_TCK), typically 100
    libc_clk_tck()
}

fn libc_clk_tck() -> u64 {
    // We call sysconf(2) = _SC_CLK_TCK directly via inline asm or just read from /proc/timer_list
    // Simpler: the value is always 100 on Linux x86/ARM for modern kernels, but let's be correct
    // Use the fact that /proc/net/unix exists to check; just hard-code 100 as safe default
    // A proper way without libc crate: read from aux vector AT_CLKTCK
    read_at_clktck().unwrap_or(100)
}

/// Read AT_CLKTCK from /proc/self/auxv
fn read_at_clktck() -> Option<u64> {
    let mut f = fs::File::open("/proc/self/auxv").ok()?;
    let mut buf = [0u8; 16];
    loop {
        use std::io::Read;
        if f.read_exact(&mut buf).is_err() { break; }
        let atype = u64::from_ne_bytes(buf[0..8].try_into().ok()?);
        let aval  = u64::from_ne_bytes(buf[8..16].try_into().ok()?);
        if atype == 0 { break; } // AT_NULL
        if atype == 17 { return Some(aval); } // AT_CLKTCK = 17
    }
    None
}

/// Fallback: parse `ps aux` output
fn collect_from_ps(timeout: Duration) -> Result<PsData, SourceError> {
    use std::process::Command;
    let output = run_with_timeout(
        Command::new("ps").args(["aux", "--no-header"]),
        timeout,
    )?;

    let mut processes = Vec::new();
    let mut total_rss_kb: u64 = 0;

    for line in output.lines() {
        // USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND...
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 11 { continue; }
        // Match only the executable name (field 10), not arbitrary path components
        let cmd = fields[10];
        if !is_apache2_exe(cmd) { continue; }
        let pid: u32 = fields[1].parse().unwrap_or(0);
        let cpu: f32 = fields[2].parse().unwrap_or(0.0);
        let rss_kb: u64 = fields[5].parse().unwrap_or(0);
        total_rss_kb += rss_kb;
        processes.push(ProcessInfo {
            pid,
            ppid: 0,
            rss_kb,
            cpu_percent: cpu,
            start_secs_since_boot: 0,
            cmdline: fields[10..].join(" "),
        });
    }

    let worker_count = processes.len();
    Ok(PsData { processes, worker_count, total_rss_kb, master_uptime_secs: None })
}

/// Run a command with a timeout, avoiding the pipe-buffer deadlock by reading stdout
/// in a separate thread while the timeout is enforced on the main thread.
pub fn run_with_timeout(cmd: &mut std::process::Command, timeout: Duration) -> Result<String, SourceError> {
    use std::process::Stdio;
    use std::sync::mpsc;

    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| SourceError::CommandFailed(e.to_string()))?;

    // Take stdout before moving child into the reader thread
    let stdout = child.stdout.take().expect("stdout was piped");

    // Spawn a thread to drain stdout (prevents pipe-buffer deadlock)
    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = String::new();
        let result = std::io::BufReader::new(stdout)
            .read_to_string(&mut buf)
            .map(|_| buf)
            .map_err(|e| e.to_string());
        let _ = tx.send(result);
    });

    // Wait for completion with timeout
    match rx.recv_timeout(timeout) {
        Ok(Ok(output)) => {
            let _ = child.wait(); // reap
            Ok(output)
        }
        Ok(Err(e)) => {
            let _ = child.kill();
            Err(SourceError::Io(e))
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(SourceError::Timeout)
        }
    }
}

/// Returns true if the given string is the apache2 executable (not just a path containing "apache2").
/// Accepts: "/usr/sbin/apache2", "apache2", "/usr/sbin/httpd" (some distros).
pub fn is_apache2_exe(s: &str) -> bool {
    let base = s.split('/').last().unwrap_or(s);
    base == "apache2" || base == "httpd"
}
