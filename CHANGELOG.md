# Changelog

## [0.1.0] - 2026-03-24

Initial release.

### Features
- Service state via `systemctl status apache2`
- Worker scoreboard and request details via `mod_status?auto`
- Port detection from `/etc/apache2/ports.conf`, sites-enabled, and `/proc/net/tcp`
- Process list with RSS/CPU via `/proc/<pid>/stat` (falls back to `ps aux`)
- Established connection count via `/proc/net/tcp` (falls back to `ss`)
- Error log tail — path auto-detected from `ErrorLog` directive in `apache2.conf`;
  falls back to `journalctl -u apache2` when the file is empty or unreadable
- Heuristic backend diagnosis (worker saturation, DNS workers, slow senders,
  DB/proxy errors in error log)
- Human-readable terminal output with ANSI colors and load-aware worker highlights
- JSON output (`--format json`) suitable for monitoring pipelines
- Per-source 5-second timeout; graceful partial output on any source failure
- Fully static binary (musl) — no glibc dependency, runs on any x86-64 Linux
