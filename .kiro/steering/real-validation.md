# BoneYard: Live Linux Validation

This document describes exactly how BoneYard reads live kernel data, what it never fabricates, and how each data path is kept honest by the test suite.

---

## Guiding rule

No metric is invented, estimated, or cached from a previous run unless the caller explicitly opts in to simulation (see `--sim-avail-pct` below). Every number in a `Finding` traces to a specific kernel file read at the moment the subcommand runs.

---

## `/proc` and `/sys` data sources

### Memory — `/proc/meminfo`

`vitalguard/memory_monitor.py::get_memory_snapshot()` opens `/proc/meminfo` via `core/proc_reader.py::read_proc_file()`, which catches `FileNotFoundError`, `PermissionError`, and `OSError` and returns `None` rather than a fallback value. The parser (`parse_meminfo`) extracts `MemTotal`, `MemFree`, `MemAvailable`, `SwapTotal`, and `SwapFree` as integers in KB. If `MemAvailable` is absent (pre-3.14 kernels), `MemFree` is used as a conservative substitute — that fallback is documented in the source comment.

`MemorySnapshot.available_percent` is derived as `mem_available_kb / mem_total_kb * 100`. No smoothing or interpolation is applied.

### CPU load — `/proc/loadavg`

`vitalguard/cpu_monitor.py::get_cpu_load_snapshot()` reads `/proc/loadavg` and parses the first three whitespace-separated tokens as `load_1m`, `load_5m`, `load_15m`. The logical CPU count comes from `os.cpu_count()`, falling back to 1 if unavailable. `load_per_core_1m` is `load_1m / max(1, cpu_count)` — a division, not a lookup table.

### Disk usage — `/proc/mounts` + `os.statvfs`

`vitalguard/disk_monitor.py::get_disk_mounts()` reads `/proc/mounts` and skips a fixed allowlist of virtual filesystem types (`proc`, `sysfs`, `tmpfs`, `cgroup`, `overlay`, `squashfs`, and others listed in `VIRTUAL_FS_TYPES`). For each remaining real mountpoint it calls `os.statvfs()` to obtain `f_blocks`, `f_bavail`, and `f_frsize`. Used percentage is `(total_bytes - avail_bytes) / total_bytes * 100`. Duplicate mountpoints (same path appearing more than once in `/proc/mounts`) are deduplicated with a `seen_mounts` set.

### Process list and RSS — `/proc/<pid>/comm`, `/proc/<pid>/cmdline`, `/proc/<pid>/status`

`core/proc_reader.py::list_pids()` lists numeric entries under `/proc` with `os.listdir("/proc")`. For each PID, `get_process_info()` reads three files:

- `/proc/<pid>/comm` — process name (stripped of trailing newline)
- `/proc/<pid>/cmdline` — full command line with NUL bytes replaced by spaces; kernel threads with no cmdline fall back to `[name]`
- `/proc/<pid>/status` — the `VmRSS:` line is parsed for the RSS value in KB

Any file that disappears mid-scan (the process exited) silently returns `None`; no stale value is substituted.

`health_evaluator.py::get_top_memory_processes()` collects all processes with `rss_kb > 0`, sorts by RSS descending, and returns the top `n` (default 3). These PIDs and their RSS values appear verbatim in `Finding.pid` and `Finding.metric_value`.

---

## TCP/UDP socket data sources

### `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`

`sentinedge/socket_auditor.py::_parse_proc_net_sockets()` reads one of these four files and parses each non-header line into a `TcpSocketEntry`. The relevant columns are:

| Column index | Field | Meaning |
|---|---|---|
| 1 | `local_address` | `HEX_IP:HEX_PORT` |
| 2 | `rem_address` | `HEX_IP:HEX_PORT` |
| 3 | `st` | socket state as hex (e.g. `0A` = `TCP_LISTEN`) |
| 9 | `inode` | socket inode number |

IPv4 addresses are stored little-endian by the kernel (`0100007F` → `127.0.0.1`). The parser reverses the byte order correctly by processing the hex string in pairs from right to left. IPv6 addresses are stored as four little-endian 32-bit words; the parser reassembles them with `ipaddress.IPv6Address`. IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) are unwrapped to their IPv4 form.

Port values are plain big-endian hex (`0050` → `80`).

`TcpSocketEntry.is_listening` returns `True` only when `state_hex.upper() == "0A"`, the kernel's `TCP_LISTEN` constant. UDP entries have no meaningful state; the auditor treats a UDP entry as "bound" when `local_port > 0` and `remote_port == 0`.

### PID ↔ socket inode mapping — `/proc/<pid>/fd/`

`sentinedge/service_scanner.py::map_inodes_to_pids()` iterates every PID returned by `list_pids()`, opens `/proc/<pid>/fd/`, and calls `os.readlink()` on each file descriptor. Symlinks of the form `socket:[<inode>]` are matched with `SOCKET_INODE_RE = re.compile(r"^socket:\[(\d+)\]$")`. The resulting dict maps `inode → pid`. When multiple processes share an inode (rare), the first PID encountered wins (`dict.setdefault`). Permission errors on `/proc/<pid>/fd/` are caught silently — the inode simply has no PID mapping.

### Finding classification

`_audit_socket_list()` applies these rules to each socket:

- **TCP LISTEN, exposed on 0.0.0.0 / :: / ::ffff:0.0.0.0, uncommon port** → `CRIT`
- **TCP LISTEN, exposed on all interfaces _or_ uncommon port (not both)** → `WARN`
- **TCP LISTEN, loopback, common port** → `INFO`
- **UDP bound on all interfaces, uncommon port** → `WARN`
- **UDP bound, loopback or common port** → `INFO`
- **Active outbound connection to non-loopback remote, process RSS ≥ 200 MB** → `WARN`
- **Active outbound connection, process RSS < 200 MB** → `INFO`

"Common ports" is a fixed set: `{22, 53, 80, 443, 631, 3306, 5432, 6379, 8080}`.

---

## Synergy correlations

`main.py::_build_synergy_correlations()` takes the live findings already produced by vitalguard and sentinedge (no second kernel read). It:

1. Groups both finding sets by `pid`.
2. For each PID present in both sets, emits one `synergy` finding whose `metric_value` is the highest RSS seen across all vitalguard findings for that PID. Severity is `CRIT` if system state is `CRITICAL` and RSS ≥ 250 MB, otherwise `WARN`.
3. If system state is `STRAINED` or `CRITICAL` and there are any WARN/CRIT network findings, emits one aggregate pressure finding whose `metric_value` is the count of those network findings.

No thresholds are hardcoded beyond those parameters; callers can override them.

---

## Simulation flag

`main.py::run_vitalguard()` accepts `--sim-avail-pct`. When set, it replaces `mem_available_kb` in the live snapshot with a computed value (`total_kb * pct / 100`) while keeping all other snapshot fields from the real `/proc/meminfo` read. This exists solely for threshold testing on systems with ample RAM and is never active in production runs (requires an explicit CLI flag).

---

## What is never fabricated

- No hardcoded memory, CPU, or disk values stand in for missing reads. If a `/proc` file is unreadable, the monitor returns `None` and the evaluator skips that check.
- No process RSS value is estimated or averaged — it is the integer from the current `VmRSS:` line.
- No socket entry is synthesised — every `TcpSocketEntry` corresponds to one line in one of the four `/proc/net/*` files at the time of the read.
- No PID-to-inode mapping is cached between runs. `map_inodes_to_pids()` performs a full `/proc/<pid>/fd/` scan on every invocation.
- Trend data written to `/tmp/boneyard_vital_state.json` by `trend_tracker.py` is timestamped and bounded to the last 6 samples. It is used only by explicit calls to `record_and_analyze_trend()`, which is not invoked by the default `vital` subcommand; it is a separate opt-in API.

---

## Test coverage of live-data paths

The unit tests in `tests/` validate every parsing layer against real-format kernel file content without touching actual `/proc`:

| Test | What it pins |
|---|---|
| `test_parse_hex_ipv4_and_port` | IPv4 little-endian decode and hex port conversion |
| `test_get_tcp_sockets_from_sample_file` | Full `/proc/net/tcp` line parse → `TcpSocketEntry` fields |
| `test_ipv6_parsing_and_sockets` | IPv6 word-swap decode, loopback `::1`, IPv4-mapped `127.0.0.1`, port |
| `test_udp_and_udp6_sockets_and_service_audit` | UDP inode→PID wiring; WARN emitted for exposed uncommon port |
| `test_cpu_and_disk_monitors` | `/proc/loadavg` parse; `os.statvfs` mock with real mount filter |
| `test_critical_memory_health` | Threshold logic for CRITICAL state from live-shaped `MemorySnapshot` |
| `test_baseline_and_trend_initial_sample` | Trend-tracker initial sample, baseline delta = 0 |
| `test_synergy_correlation_shared_pid` | CRIT correlation for shared PID + system-pressure aggregate finding |

All eight tests pass under `python3 -m unittest discover -s tests -v`.
