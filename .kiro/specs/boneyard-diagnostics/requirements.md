# Requirements: BoneYard CLI

1. **Vital Diagnostics (`vital`)**: Inspect memory availability, load averages, disk mount usage, and heavy processes, returning structured findings or JSON output.
2. **Network & Socket Audit (`sentinel`)**: Enumerate active TCP/UDP sockets across IPv4 and IPv6, map socket inodes to processes, and flag notable findings.
3. **Combined Correlation (`synergy`)**: Run vital and sentinel checks together and correlate overlapping PIDs or system pressure findings.
4. **Testability**: All core parsing, evaluation, and correlation logic must be covered by deterministic unit tests.
