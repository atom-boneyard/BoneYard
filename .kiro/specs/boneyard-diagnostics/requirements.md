# Requirements: BoneYard CLI

1. **Vital Diagnostics (`vital`)**: Inspect memory availability, load averages, disk mount usage, and heavy processes, returning structured findings or JSON output.
2. **Network & Socket Audit (`sentinel`)**: Enumerate active TCP/UDP sockets across IPv4 and IPv6, map socket inodes to processes, and flag notable findings.
3. **Combined Correlation (`synergy`)**: Run vital and sentinel checks together and correlate overlapping PIDs or system pressure findings.
4. **Testability**: All core parsing, evaluation, and correlation logic must be covered by deterministic unit tests.
5. **Memory Trend Tracking**: The `trend_tracker` module records timestamped memory snapshots (capped at 6 samples in `/tmp/boneyard_vital_state.json`) and computes direction, rate, and deviation from a saved baseline; it must not be invoked automatically by the `vital` subcommand — it is an explicit opt-in API.
6. **Threshold Simulation (`--sim-avail-pct`)**: The `vital` subcommand accepts an optional `--sim-avail-pct` flag that overrides `MemAvailable` in the live snapshot to a computed fraction of total RAM, enabling threshold testing without modifying system state; all other snapshot fields remain from the real `/proc/meminfo` read.
