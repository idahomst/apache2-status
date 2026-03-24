use std::collections::HashSet;
use std::fs;
use std::io::BufRead;
use std::time::Duration;
use crate::errors::SourceError;
use crate::collector::ps::run_with_timeout;

#[derive(Debug, Clone, Default)]
pub struct SsData {
    pub listening_ports: Vec<u16>,
    pub established_count: u32,
    pub raw_listen: String,
    pub raw_estab: String,
}

/// Collect socket data. Tries /proc/net/tcp{,6} first (works without root for listen,
/// and gives full established info as root). Falls back to `ss`.
pub fn collect(apache_ports: &[u16], timeout: Duration) -> Result<SsData, SourceError> {
    let proc_result = collect_from_proc(apache_ports);
    match proc_result {
        Ok(d) => Ok(d),
        Err(_) => collect_from_ss(apache_ports, timeout),
    }
}

fn collect_from_proc(apache_ports: &[u16]) -> Result<SsData, SourceError> {
    let apache_pids = crate::collector::ps::apache2_pids_from_proc().unwrap_or_default();
    let port_set: HashSet<u16> = apache_ports.iter().cloned().collect();

    // Build inode → pid map for apache2 processes
    let mut inode_to_pid: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    for &pid in &apache_pids {
        let fd_dir = format!("/proc/{}/fd", pid);
        if let Ok(fds) = fs::read_dir(&fd_dir) {
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path()) {
                    let s = target.to_string_lossy();
                    if let Some(rest) = s.strip_prefix("socket:[") {
                        if let Some(inode_str) = rest.strip_suffix("]") {
                            if let Ok(inode) = inode_str.parse::<u64>() {
                                inode_to_pid.insert(inode, pid);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut listening_ports = Vec::new();
    let mut established_count = 0u32;

    for file in &["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(f) = fs::File::open(file) else { continue };
        for line in std::io::BufReader::new(f).lines().flatten().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 { continue; }
            let state = fields[3];
            let local = fields[1];
            let inode: u64 = fields[9].parse().unwrap_or(0);

            if state == "0A" {
                // LISTEN — check if it's an apache port
                if let Some(port_hex) = local.split(':').last() {
                    if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                        if inode_to_pid.contains_key(&inode) {
                            listening_ports.push(port);
                        }
                    }
                }
            } else if state == "01" {
                // ESTABLISHED — check if it's to one of our apache ports
                if let Some(port_hex) = local.split(':').last() {
                    if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                        if port_set.contains(&port) {
                            // Only count if the socket belongs to apache2
                            if inode_to_pid.contains_key(&inode) || apache_pids.is_empty() {
                                established_count += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    listening_ports.sort();
    listening_ports.dedup();

    Ok(SsData {
        listening_ports,
        established_count,
        raw_listen: String::new(),
        raw_estab: String::new(),
    })
}

fn collect_from_ss(apache_ports: &[u16], timeout: Duration) -> Result<SsData, SourceError> {
    let listen_out = run_with_timeout(
        std::process::Command::new("ss").args(["-tlnp"]),
        timeout,
    ).unwrap_or_default();

    let estab_out = run_with_timeout(
        std::process::Command::new("ss").args(["-tn", "state", "established"]),
        timeout,
    ).unwrap_or_default();

    let mut listening_ports = Vec::new();
    for line in listen_out.lines() {
        if !line.contains("apache2") && !line.contains("httpd") { continue; }
        // Local Address:Port — e.g. "0.0.0.0:80" or "*:443"
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 { continue; }
        if let Some(port_str) = fields[3].split(':').last() {
            if let Ok(p) = port_str.parse::<u16>() {
                listening_ports.push(p);
            }
        }
    }

    let port_set: HashSet<u16> = apache_ports.iter().cloned().collect();
    let mut established_count = 0u32;
    for line in estab_out.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 { continue; }
        // Local addr:port
        if let Some(port_str) = fields[3].split(':').last() {
            if let Ok(p) = port_str.parse::<u16>() {
                if port_set.contains(&p) {
                    established_count += 1;
                }
            }
        }
    }

    listening_ports.sort();
    listening_ports.dedup();

    Ok(SsData {
        listening_ports,
        established_count,
        raw_listen: listen_out,
        raw_estab: estab_out,
    })
}
