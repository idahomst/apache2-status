use std::fs;
use std::io::BufRead;
use regex::Regex;
/// Detect Apache listening ports via a priority chain.
pub fn detect_ports(override_port: Option<u16>, timeout_secs: u64) -> Vec<u16> {
    if let Some(p) = override_port {
        return vec![p];
    }

    let mut ports: Vec<u16> = Vec::new();

    // 1. /etc/apache2/ports.conf
    ports.extend(parse_ports_conf("/etc/apache2/ports.conf"));

    // 2. sites-enabled vhost configs
    if ports.is_empty() {
        ports.extend(parse_sites_enabled("/etc/apache2/sites-enabled"));
    }

    // 3. /proc/net/tcp + /proc/net/tcp6 (root) or ss -tlnp fallback
    if ports.is_empty() {
        ports.extend(detect_ports_proc_or_ss());
    }

    // 4. Probe common ports
    if ports.is_empty() {
        for &p in &[80u16, 8080, 443, 8443] {
            if probe_port(p, timeout_secs) {
                ports.push(p);
                break;
            }
        }
    }

    ports.sort();
    ports.dedup();
    ports
}

fn parse_ports_conf(path: &str) -> Vec<u16> {
    let Ok(content) = fs::read_to_string(path) else { return vec![] };
    let re_plain = Regex::new(r"(?m)^\s*Listen\s+(\d+)\s*$").unwrap();
    let re_addr = Regex::new(r"(?m)^\s*Listen\s+[\d.:a-fA-F\[\]]+:(\d+)\s*$").unwrap();
    let mut ports = Vec::new();
    for cap in re_plain.captures_iter(&content) {
        if let Ok(p) = cap[1].parse::<u16>() { ports.push(p); }
    }
    for cap in re_addr.captures_iter(&content) {
        if let Ok(p) = cap[1].parse::<u16>() { ports.push(p); }
    }
    ports
}

fn parse_sites_enabled(dir: &str) -> Vec<u16> {
    let Ok(entries) = fs::read_dir(dir) else { return vec![] };
    let re = Regex::new(r"(?i)<VirtualHost\s+[^:>]+:(\d+)>").unwrap();
    let mut ports = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("conf") { continue; }
        if let Ok(content) = fs::read_to_string(&path) {
            for cap in re.captures_iter(&content) {
                if let Ok(p) = cap[1].parse::<u16>() {
                    ports.push(p);
                }
            }
        }
    }
    ports
}

/// Try /proc/net/tcp{,6} first (requires knowing apache2 pids),
/// fall back to `ss -tlnp`.
fn detect_ports_proc_or_ss() -> Vec<u16> {
    // Gather apache2 pids from /proc
    let apache_pids = crate::collector::ps::apache2_pids_from_proc()
        .unwrap_or_default();

    if !apache_pids.is_empty() {
        // Read /proc/net/tcp and /proc/net/tcp6
        let mut ports = Vec::new();
        for file in &["/proc/net/tcp", "/proc/net/tcp6"] {
            ports.extend(ports_from_proc_net(file, &apache_pids));
        }
        if !ports.is_empty() {
            return ports;
        }
    }

    // Fall back to ss
    ports_from_ss()
}

/// Parse /proc/net/tcp or /proc/net/tcp6.
/// Format: sl  local_address  rem_address  st  tx_queue:rx_queue  ...  inode
/// We look for state=0A (LISTEN) and inode owned by an apache2 process.
pub fn ports_from_proc_net(path: &str, apache_pids: &[u32]) -> Vec<u16> {
    // Build a set of inodes belonging to apache2 processes
    let mut apache_inodes = std::collections::HashSet::new();
    for &pid in apache_pids {
        let fd_dir = format!("/proc/{}/fd", pid);
        if let Ok(fds) = fs::read_dir(&fd_dir) {
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path()) {
                    let s = target.to_string_lossy();
                    if let Some(inode_str) = s.strip_prefix("socket:[") {
                        if let Some(inode_str) = inode_str.strip_suffix("]") {
                            if let Ok(inode) = inode_str.parse::<u64>() {
                                apache_inodes.insert(inode);
                            }
                        }
                    }
                }
            }
        }
    }

    let Ok(f) = fs::File::open(path) else { return vec![] };
    let mut ports = Vec::new();
    for line in std::io::BufReader::new(f).lines().flatten().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 { continue; }
        let state = fields[3];
        if state != "0A" { continue; } // 0A = LISTEN
        // local_address is hex "XXXXXXXX:PPPP" (IPv4) or 32hex:PPPP (IPv6)
        let local = fields[1];
        if let Some(port_hex) = local.split(':').last() {
            if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                let inode: u64 = fields[9].parse().unwrap_or(0);
                // Accept if inode matches apache2 OR if apache_inodes is empty
                if apache_inodes.is_empty() || apache_inodes.contains(&inode) {
                    ports.push(port);
                }
            }
        }
    }
    ports
}

fn ports_from_ss() -> Vec<u16> {
    let out = std::process::Command::new("ss")
        .args(["-tlnp"])
        .output();
    let Ok(out) = out else { return vec![] };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let re = Regex::new(r"apache2").unwrap();
    let re_port = Regex::new(r"[:\s](\d+)\s+0\.0\.0\.0:\*").unwrap();
    let mut ports = Vec::new();
    for line in stdout.lines() {
        if re.is_match(line) {
            if let Some(cap) = re_port.captures(line) {
                if let Ok(p) = cap[1].parse::<u16>() {
                    ports.push(p);
                }
            }
        }
    }
    ports
}

fn probe_port(port: u16, timeout_secs: u64) -> bool {
    use std::net::TcpStream;
    use std::time::Duration;
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_secs(timeout_secs.min(1)),
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ports_conf_listen_plain() {
        let content = "Listen 80\nListen 443\n# comment\n";
        let re_plain = Regex::new(r"(?m)^\s*Listen\s+(\d+)\s*$").unwrap();
        let mut ports = Vec::new();
        for cap in re_plain.captures_iter(content) {
            if let Ok(p) = cap[1].parse::<u16>() { ports.push(p); }
        }
        assert_eq!(ports, vec![80, 443]);
    }

    #[test]
    fn test_parse_ports_conf_listen_addr() {
        let content = "Listen 0.0.0.0:8080\n";
        let re_addr = Regex::new(r"(?m)^\s*Listen\s+[\d.:a-fA-F\[\]]+:(\d+)\s*$").unwrap();
        let mut ports = Vec::new();
        for cap in re_addr.captures_iter(content) {
            if let Ok(p) = cap[1].parse::<u16>() { ports.push(p); }
        }
        assert_eq!(ports, vec![8080]);
    }
}
