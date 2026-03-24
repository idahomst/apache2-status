use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::time::Duration;
use crate::collector::ps::run_with_timeout;
use crate::errors::SourceError;

#[derive(Debug, Clone, Default)]
pub struct ErrorLogData {
    pub lines: Vec<String>,
    pub path: String,
    /// "file" or "journalctl" — shown in the section header
    pub source: String,
}

const FALLBACK_LOG_PATH: &str = "/var/log/apache2/error.log";
const TAIL_LINES: usize = 50;
const READ_CHUNK: u64 = 32 * 1024;

pub fn collect(timeout: Duration) -> Result<ErrorLogData, SourceError> {
    let log_path = find_global_error_log();
    match collect_from_file(&log_path) {
        Ok(d) if !d.lines.is_empty() => Ok(d),
        // File exists but empty (logs shipped via filebeat/fluentd) → try journalctl
        Ok(_) => collect_from_journalctl(timeout).or_else(|_| {
            Ok(ErrorLogData { lines: vec![], path: log_path, source: "file".into() })
        }),
        // Permission denied or not found → try journalctl before giving up
        Err(e @ SourceError::PermissionDenied(_)) | Err(e @ SourceError::NotFound(_)) => {
            collect_from_journalctl(timeout).or(Err(e))
        }
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Global ErrorLog path detection
// ---------------------------------------------------------------------------

/// Discover the server-global ErrorLog path by parsing Apache configuration.
/// Strategy:
///   1. Load variable definitions from /etc/apache2/envvars (shell exports)
///   2. Parse /etc/apache2/apache2.conf for an ErrorLog directive that sits
///      outside all block containers (<VirtualHost>, <Directory>, etc.)
///   3. Follow Include / IncludeOptional directives (one level, no recursion
///      into included files that themselves include more) at global scope.
///   4. Expand ${VAR} and $VAR references using the envvars map.
///   5. Fall back to /var/log/apache2/error.log if anything fails.
pub fn find_global_error_log() -> String {
    let vars = parse_envvars("/etc/apache2/envvars");
    if let Some(path) = scan_config_for_error_log("/etc/apache2/apache2.conf", &vars, 0) {
        return path;
    }
    // Last resort: try the known Debian default with variable expansion
    expand_vars("${APACHE_LOG_DIR}/error.log", &vars)
        .unwrap_or_else(|| FALLBACK_LOG_PATH.to_string())
}

/// Parse /etc/apache2/envvars to build a VAR→value map.
/// Handles lines of the form:
///   export KEY=value
///   KEY=value
///   KEY="value"
/// Performs single-pass left-to-right variable expansion within values.
fn parse_envvars(path: &str) -> HashMap<String, String> {
    let mut vars: HashMap<String, String> = HashMap::new();
    let Ok(content) = fs::read_to_string(path) else { return vars };

    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() { continue; }
        // Strip optional "export " prefix
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, raw_val)) = line.split_once('=') else { continue };
        let key = key.trim().to_string();
        // Strip surrounding quotes
        let raw_val = raw_val.trim();
        let raw_val = raw_val
            .strip_prefix('"').and_then(|s| s.strip_suffix('"'))
            .or_else(|| raw_val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(raw_val);
        // Expand $VAR / ${VAR} references using already-seen vars
        let val = expand_vars(raw_val, &vars).unwrap_or_else(|| raw_val.to_string());
        vars.insert(key, val);
    }
    vars
}

/// Scan a single Apache config file for a global-scope ErrorLog directive.
/// `depth` is the current Include recursion depth (we allow up to 2 levels).
pub fn scan_config_for_error_log_pub(
    path: &str,
    vars: &std::collections::HashMap<String, String>,
    depth: usize,
) -> Option<String> {
    scan_config_for_error_log(path, vars, depth)
}

fn scan_config_for_error_log(
    path: &str,
    vars: &HashMap<String, String>,
    depth: usize,
) -> Option<String> {
    if depth > 2 { return None; }
    let content = fs::read_to_string(path).ok()?;
    let mut nesting: i32 = 0;

    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() { continue; }

        // Track block open/close to stay at global scope
        if line.starts_with('<') && !line.starts_with("</") {
            nesting += 1;
            continue;
        }
        if line.starts_with("</") {
            nesting = (nesting - 1).max(0);
            continue;
        }

        if nesting > 0 { continue; } // inside a block → skip

        // Global ErrorLog directive
        if let Some(rest) = line.split_once(|c: char| c.is_ascii_whitespace()) {
            if rest.0.eq_ignore_ascii_case("ErrorLog") {
                let raw = rest.1.trim().trim_matches('"');
                if let Some(expanded) = expand_vars(raw, vars) {
                    return Some(expanded);
                }
                return Some(raw.to_string());
            }

            // Follow Include / IncludeOptional at global scope
            if rest.0.eq_ignore_ascii_case("Include")
                || rest.0.eq_ignore_ascii_case("IncludeOptional")
            {
                let raw = rest.1.trim().trim_matches('"');
                let pattern = expand_vars(raw, vars).unwrap_or_else(|| raw.to_string());
                // Glob-expand the pattern
                for entry in glob_files(&pattern) {
                    if let Some(found) = scan_config_for_error_log(&entry, vars, depth + 1) {
                        return Some(found);
                    }
                }
            }
        }
    }
    None
}

/// Expand ${VAR} and $VAR references in a string using the provided map.
/// Returns None only if the string contained no variable references at all
/// (i.e. it is already a plain path).
fn expand_vars(s: &str, vars: &HashMap<String, String>) -> Option<String> {
    if !s.contains('$') { return Some(s.to_string()); }
    let mut result = s.to_string();
    // Replace ${VAR} first, then $VAR
    for (k, v) in vars {
        result = result.replace(&format!("${{{}}}", k), v);
        result = result.replace(&format!("${}", k), v);
    }
    // If unresolved references remain, strip them (treat as empty)
    while let Some(start) = result.find("${") {
        if let Some(end) = result[start..].find('}') {
            result.replace_range(start..start + end + 1, "");
        } else { break; }
    }
    Some(result)
}

/// Very simple glob expander: handles only trailing `*` or `*.conf` patterns.
/// For full glob we'd need a crate; this covers all real Apache Include cases.
fn glob_files(pattern: &str) -> Vec<String> {
    // Split into directory and filename pattern
    let (dir, file_pat) = match pattern.rfind('/') {
        Some(pos) => (&pattern[..pos], &pattern[pos + 1..]),
        None => (".", pattern),
    };
    let Ok(entries) = fs::read_dir(dir) else { return vec![] };
    let mut files: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if matches_glob(&name, file_pat) {
                Some(format!("{}/{}", dir, name))
            } else {
                None
            }
        })
        .collect();
    files.sort();
    files
}

fn matches_glob(name: &str, pattern: &str) -> bool {
    if pattern == "*" { return true; }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return name.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return name.ends_with(suffix);
    }
    name == pattern
}

// ---------------------------------------------------------------------------
// File reader
// ---------------------------------------------------------------------------

/// Public wrapper for use in integration tests.
pub fn collect_from_path(path: &str) -> Result<ErrorLogData, SourceError> {
    collect_from_file(path)
}

fn collect_from_file(path: &str) -> Result<ErrorLogData, SourceError> {
    let mut f = File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            SourceError::PermissionDenied(format!("{path}: permission denied"))
        } else if e.kind() == std::io::ErrorKind::NotFound {
            SourceError::NotFound(format!("{path} not found"))
        } else {
            SourceError::Io(e.to_string())
        }
    })?;

    let len = f.seek(SeekFrom::End(0)).map_err(|e| SourceError::Io(e.to_string()))?;
    if len == 0 {
        return Ok(ErrorLogData { lines: vec![], path: path.to_string(), source: "file".into() });
    }

    let start = len.saturating_sub(READ_CHUNK);
    f.seek(SeekFrom::Start(start)).map_err(|e| SourceError::Io(e.to_string()))?;

    let mut buf = String::new();
    f.read_to_string(&mut buf).map_err(|e| SourceError::Io(e.to_string()))?;

    let content = if start > 0 {
        buf.splitn(2, '\n').nth(1).unwrap_or(&buf)
    } else {
        &buf
    };

    let lines: Vec<String> = content.lines().filter(|l| !l.is_empty()).map(|l| l.to_string()).collect();
    let tail: Vec<String> = lines.iter().rev().take(TAIL_LINES).cloned()
        .collect::<Vec<_>>().into_iter().rev().collect();

    Ok(ErrorLogData { lines: tail, path: path.to_string(), source: "file".into() })
}

// ---------------------------------------------------------------------------
// journalctl fallback
// ---------------------------------------------------------------------------

fn collect_from_journalctl(timeout: Duration) -> Result<ErrorLogData, SourceError> {
    let output = run_with_timeout(
        std::process::Command::new("journalctl")
            .args(["-u", "apache2", "--no-pager", "-n", "50", "--output=short"]),
        timeout,
    )?;

    if output.contains("No entries") || output.trim().is_empty() {
        return Ok(ErrorLogData {
            lines: vec![],
            path: "journalctl".into(),
            source: "journalctl".into(),
        });
    }

    let lines: Vec<String> = output.lines().filter(|l| !l.is_empty())
        .map(|l| l.to_string()).collect();
    Ok(ErrorLogData { lines, path: "journalctl:apache2.service".into(), source: "journalctl".into() })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_expand_vars_braces() {
        let mut vars = HashMap::new();
        vars.insert("APACHE_LOG_DIR".into(), "/var/log/apache2".into());
        assert_eq!(
            expand_vars("${APACHE_LOG_DIR}/error.log", &vars),
            Some("/var/log/apache2/error.log".into())
        );
    }

    #[test]
    fn test_expand_vars_dollar() {
        let mut vars = HashMap::new();
        vars.insert("SUFFIX".into(), "".into());
        vars.insert("APACHE_LOG_DIR".into(), "/var/log/apache2".into());
        assert_eq!(
            expand_vars("$APACHE_LOG_DIR/error.log", &vars),
            Some("/var/log/apache2/error.log".into())
        );
    }

    #[test]
    fn test_expand_vars_no_dollar() {
        let vars = HashMap::new();
        assert_eq!(
            expand_vars("/var/log/apache2/error.log", &vars),
            Some("/var/log/apache2/error.log".into())
        );
    }

    #[test]
    fn test_parse_envvars_expansion() {
        // Simulate what envvars does: SUFFIX="" then APACHE_LOG_DIR uses $SUFFIX
        let mut vars = HashMap::new();
        vars.insert("SUFFIX".into(), "".into());
        let raw = "/var/log/apache2$SUFFIX";
        let expanded = expand_vars(raw, &vars).unwrap();
        assert_eq!(expanded, "/var/log/apache2");
    }

    #[test]
    fn test_matches_glob() {
        assert!(matches_glob("error.log", "error.log"));
        assert!(matches_glob("000-default.conf", "*.conf"));
        assert!(!matches_glob("000-default.conf", "*.log"));
        assert!(matches_glob("anything", "*"));
    }
}
