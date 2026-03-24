pub mod error_log;
pub mod mod_status;
pub mod port;
pub mod ps;
pub mod ss;
pub mod systemctl;

use std::time::{Duration, Instant};
use crate::config::Config;
use crate::errors::SourceError;

/// Timing + result wrapper for each source
#[derive(Debug, Clone)]
pub struct SourceResult<T> {
    pub data: Result<T, SourceError>,
    pub duration_ms: u64,
}

impl<T> SourceResult<T> {
    fn collect<F: FnOnce() -> Result<T, SourceError>>(f: F) -> Self {
        let t = Instant::now();
        let data = f();
        SourceResult { data, duration_ms: t.elapsed().as_millis() as u64 }
    }
}

/// All data collected from system sources
#[derive(Debug)]
pub struct CollectedData {
    pub ports: Vec<u16>,
    pub mod_status: Option<SourceResult<mod_status::ModStatusData>>,
    pub systemctl: Option<SourceResult<systemctl::SystemctlData>>,
    pub ps: Option<SourceResult<ps::PsData>>,
    pub ss: Option<SourceResult<ss::SsData>>,
    pub error_log: Option<SourceResult<error_log::ErrorLogData>>,
}

pub fn run_all(config: &Config) -> CollectedData {
    let timeout = Duration::from_secs(config.timeout);

    // Port detection first (needed for mod_status and ss)
    let ports = port::detect_ports(config.port, config.timeout);

    // Run collectors concurrently using threads
    let to = timeout;
    let ports_clone = ports.clone();

    let do_mod_status = config.source_enabled("mod_status");
    let do_systemctl  = config.source_enabled("systemctl");
    let do_ps         = config.source_enabled("ps");
    let do_ss         = config.source_enabled("ss");
    let do_error_log  = config.source_enabled("error_log");

    // We spawn threads and collect results
    let mod_status_handle = if do_mod_status && !ports.is_empty() {
        let port = ports[0];
        Some(std::thread::spawn(move || {
            SourceResult::collect(|| mod_status::collect(port, to))
        }))
    } else {
        None
    };

    let systemctl_handle = if do_systemctl {
        Some(std::thread::spawn(move || {
            SourceResult::collect(|| systemctl::collect(to))
        }))
    } else {
        None
    };

    let ps_handle = if do_ps {
        Some(std::thread::spawn(move || {
            SourceResult::collect(|| ps::collect(to))
        }))
    } else {
        None
    };

    let ss_handle = if do_ss {
        let ports2 = ports_clone.clone();
        Some(std::thread::spawn(move || {
            SourceResult::collect(|| ss::collect(&ports2, to))
        }))
    } else {
        None
    };

    let error_log_handle = if do_error_log {
        Some(std::thread::spawn(move || {
            SourceResult::collect(|| error_log::collect(to))
        }))
    } else {
        None
    };

    CollectedData {
        ports,
        mod_status: mod_status_handle.map(|h| h.join().unwrap()),
        systemctl: systemctl_handle.map(|h| h.join().unwrap()),
        ps: ps_handle.map(|h| h.join().unwrap()),
        ss: ss_handle.map(|h| h.join().unwrap()),
        error_log: error_log_handle.map(|h| h.join().unwrap()),
    }
}
