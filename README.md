# BoneYard

Modular Linux diagnostic and network audit CLI written in Python. Combines system health monitoring (`vitalguard`) and socket/service auditing (`sentinedge`) over shared models (`core`) with cross-module correlation (`synergy`).

## Project Structure

- `main.py`: CLI entry point (`vital`, `sentinel`, `synergy`, and `--json`).
- `core/`: Shared data structures (`Finding`, `Severity`) and system reading utilities.
- `vitalguard/`: Memory, CPU load, disk mount, and process health checks.
- `sentinedge/`: IPv4/IPv6 TCP and UDP socket parsers and network service audits.
- `tests/`: Unit test suite covering monitors, socket parsing, service audits, and correlation logic.

## Usage

    python3 main.py --help
    python3 main.py vital
    python3 main.py sentinel
    python3 main.py synergy --json

## Running Tests

    python3 -m unittest discover -s tests -v

## Kiro CLI Workflow

Includes `.kiro/steering/` and `.kiro/specs/` to define project conventions and diagnostic requirements. Core modules were built and tested on Linux, while Kiro CLI and `.kiro/` artifacts standardized conventions, requirements specs, and final documentation review.

### Recent Kiro CLI Audit & Validation Update
- Generated `.kiro/steering/real-validation.md` via `kiro-cli` to document exact `/proc` and `/proc/net/*` parsing rules, PID-to-inode mapping, and non-fabricated telemetry guarantees.
- Updated `.kiro/specs/boneyard-diagnostics/requirements.md` after running `unittest` to cover `trend_tracker` and explicit threshold simulation (`--sim-avail-pct`).
