# apache2-status

A single-binary CLI diagnostic tool for Apache2 on Debian, Ubuntu, and derivatives.
Run it on any server and get an instant, structured summary of Apache's state — no
browser, no `curl`, no external dependencies.

```
════════════════════════════════════════════
║ Apache2 Status  web01  2026-03-24T09:00Z ║
════════════════════════════════════════════

[SERVICE]
  Status : active (running) since 3 days 4h
  PID    : 1234   Workers: 12   RSS: 210 MB

[PORTS & CONNECTIONS]
  Listening : 80, 443
  Active    : 47 established connections

[WORKERS]
  [_] Waiting       32  idle, ready for next request
  [W] Sending       18  writing response to client     ▲
  [K] Keepalive      5  connection kept alive (no active request)
  ─────────────────────────────────────────────────────────────
  total:  55  ·  busy: 23 (42%)  ·  idle: 32  ·  up: 3d 4h  ·  accesses: 98432

[RECENT ERRORS  (last 50 lines of error.log)]
  [error] 1 occurrence: upstream timed out (110) while reading

[DIAGNOSIS]
  ⚠ High sender ratio: 18 of 23 busy workers in 'W' state with >5s duration
    → Possible backend slowdown (database, upstream proxy).

[DATA SOURCES]
  ✓ mod_status     (1ms)
  ✓ systemctl      (55ms)
  ✓ ps             (8ms)
  ✓ ss             (11ms)
  ✓ error_log      (0ms)  /var/log/apache2/error.log
```

## What it checks

| Source | Data collected |
|--------|---------------|
| `mod_status` | Worker scoreboard, busy/idle counts, uptime, total accesses |
| `systemctl` | Service state, PID, uptime |
| `/proc` | Process list, RSS, CPU; socket states (falls back to `ps`/`ss`) |
| `apache2.conf` | Global `ErrorLog` path (auto-detected, with variable expansion) |
| `error.log` | Last 50 lines; falls back to `journalctl -u apache2` if file is empty or unreadable |

## Heuristic diagnosis

The tool flags potential issues automatically:

- Worker pool saturation (>90% busy)
- Slow sender ratio — many workers in `W` state with >5s duration (backend slowdown)
- DNS lookup workers (`D` state) — suggests `HostnameLookups Off` is missing
- Keepalive overload — too many slots tied up in keepalive
- Request pile-up on a single URL
- DB/proxy errors in the error log (`MySQL`, `SQLSTATE`, `upstream timed out`, etc.)

## Usage

```
apache2-status [OPTIONS]

Options:
  -f, --format <fmt>     Output format: human (default), json
  -t, --timeout <secs>   Per-source timeout in seconds [default: 5]
      --no-color         Disable ANSI colors
      --port <port>      Override auto-detected Apache port
      --sources <list>   Comma-separated subset: mod_status,systemctl,ps,ss,error_log
      --hint             Print instructions for enabling mod_status
  -v, --verbose          Show raw data (full error log lines, scoreboard string)
  -h, --help             Show help
  -V, --version          Show version
```

Exit codes: `0` all sources OK · `1` partial data · `2` no data · `3` Apache not running

### Examples

```bash
# Standard check
apache2-status

# JSON output for monitoring
apache2-status --format json | jq .diagnosis

# Check only service and process state (no HTTP)
apache2-status --sources systemctl,ps

# Non-root: error.log unreadable, journalctl used automatically as fallback
apache2-status
```

## Download

Pre-built static binary (x86-64, no dependencies):

**[Releases →](https://github.com/idahomst/apache2-status/releases)**

```bash
curl -Lo apache2-status https://github.com/idahomst/apache2-status/releases/latest/download/apache2-status
chmod +x apache2-status
sudo mv apache2-status /usr/local/bin/
```

## Build from source

Requires Rust 1.70+.

```bash
git clone https://github.com/idahomst/apache2-status.git
cd apache2-status
cargo build --release
# Binary: target/release/apache2-status
```

For a fully static binary (no glibc dependency, runs on any x86-64 Linux):

```bash
rustup target add x86_64-unknown-linux-musl
sudo apt install musl-tools
cargo build --release --target x86_64-unknown-linux-musl
# Binary: target/x86_64-unknown-linux-musl/release/apache2-status
```

## mod_status requirement

Worker scoreboard data requires `mod_status` to be enabled and accessible from localhost.
If it is missing, all other data sources still work — only the `[WORKERS]` section is skipped.

To enable:

```bash
a2enmod status
```

Add to your Apache config (e.g. `/etc/apache2/conf-enabled/status.conf`):

```apache
<Location /server-status>
    SetHandler server-status
    Require local
</Location>
ExtendedStatus On
```

```bash
systemctl reload apache2
```

## License

MIT
