# BoneYard Project Conventions

- Target platform: Linux diagnostic and audit utility using standard library modules and `/proc` or `/sys` interfaces where applicable.
- Modules:
  - `core/`: Shared data models (`Finding`, `Severity`) and low-level system helpers.
  - `vitalguard/`: Memory, CPU load, disk mount monitoring, and process health evaluation.
  - `sentinedge/`: TCP/UDP IPv4/IPv6 socket inspection and network service auditing.
  - `main.py`: CLI entry point supporting `vital`, `sentinel`, and `synergy` subcommands plus `--json` output.
- Testing: Keep unit tests under `tests/` runnable via `python3 -m unittest discover -s tests -v`.
- Documentation: Maintain clear technical English documentation and avoid fabricated telemetry or unverified claims.
