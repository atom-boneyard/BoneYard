import argparse
import sys
from typing import List

from core.models import Finding, Severity
from core.reporter import print_findings
from sentinedge.service_scanner import audit_network_services
from vitalguard.health_evaluator import evaluate_system_health
from vitalguard.memory_monitor import MemorySnapshot, get_memory_snapshot


def _build_synergy_correlations(
    state: str,
    vital_findings: List[Finding],
    net_findings: List[Finding],
) -> List[Finding]:
    """Genera hallazgos de correlación cruzada entre vitalguard y sentinedge."""
    correlations: List[Finding] = []

    vital_by_pid = {}
    for f in vital_findings:
        if f.pid is not None:
            vital_by_pid.setdefault(f.pid, []).append(f)

    net_by_pid = {}
    for f in net_findings:
        if f.pid is not None:
            net_by_pid.setdefault(f.pid, []).append(f)

    shared_pids = sorted(set(vital_by_pid.keys()).intersection(net_by_pid.keys()))
    for pid in shared_pids:
        v_list = vital_by_pid[pid]
        n_list = net_by_pid[pid]
        max_rss = max((f.metric_value or 0.0) for f in v_list)
        net_titles = sorted({f.title for f in n_list})
        sev = Severity.CRIT if state == "CRITICAL" and max_rss >= 250.0 else Severity.WARN
        correlations.append(
            Finding(
                source="synergy",
                severity=sev,
                title="Heavy memory process with active network sockets",
                detail=(
                    f"PID {pid} appears in top RSS ({max_rss:.1f} MB) and network audit "
                    f"({', '.join(net_titles)}) while system state is {state}"
                ),
                pid=pid,
                metric_value=max_rss,
                tags=["synergy", "pid-overlap", "resource-network"],
            )
        )

    exposed_sockets = [
        f for f in net_findings
        if f.severity in (Severity.WARN, Severity.CRIT)
    ]
    if state in ("STRAINED", "CRITICAL") and exposed_sockets:
        sev = Severity.CRIT if state == "CRITICAL" else Severity.WARN
        correlations.append(
            Finding(
                source="synergy",
                severity=sev,
                title="System resource pressure paired with notable network sockets",
                detail=(
                    f"System is {state} while {len(exposed_sockets)} WARN/CRIT network finding(s) "
                    f"are active"
                ),
                metric_value=float(len(exposed_sockets)),
                tags=["synergy", "system-pressure", "network-exposure"],
            )
        )

    return correlations


def run_vitalguard(as_json: bool = False, simulated_avail_pct: float | None = None) -> int:
    """Ejecuta el diagnóstico de memoria y procesos pesados."""
    snap = get_memory_snapshot()
    if simulated_avail_pct is not None:
        # Permite simular baja disponibilidad de RAM sin saturar el sistema real
        sim_avail_kb = int((snap.mem_total_kb * simulated_avail_pct) / 100.0)
        snap = MemorySnapshot(
            mem_total_kb=snap.mem_total_kb,
            mem_free_kb=min(snap.mem_free_kb, sim_avail_kb),
            mem_available_kb=max(0, sim_avail_kb),
            swap_total_kb=snap.swap_total_kb,
            swap_free_kb=snap.swap_free_kb,
        )

    state, findings = evaluate_system_health(snap)
    if not as_json:
        print(f"=== VITALGUARD | Estado: {state} ===")
    print_findings(findings, as_json=as_json)
    return 0


def run_sentinedge(as_json: bool = False) -> int:
    """Ejecuta la auditoría de sockets TCP/UDP (IPv4 e IPv6) y procesos asociados."""
    findings = audit_network_services()
    if not as_json:
        print("=== SENTINEDGE | Auditoría de Red y Procesos ===")
    print_findings(findings, as_json=as_json)
    return 0


def run_synergy(as_json: bool = False) -> int:
    """Ejecuta ambas herramientas sobre el mismo esqueleto, correlaciona hallazgos y destaca PIDs compartidos."""
    snap = get_memory_snapshot()
    state, vital_findings = evaluate_system_health(snap)
    net_findings = audit_network_services()
    corr_findings = _build_synergy_correlations(state, vital_findings, net_findings)

    vital_pids = {f.pid for f in vital_findings if f.pid is not None}
    net_pids = {f.pid for f in net_findings if f.pid is not None}
    shared_pids = sorted(vital_pids.intersection(net_pids))

    if not as_json:
        print(f"=== BONE-YARD SINERGIA | Estado del sistema: {state} ===")
        print("--- [vitalguard] Recursos y procesos ---")
        print_findings(vital_findings, as_json=False)
        print("--- [sentinedge] Puertos y conexiones ---")
        print_findings(net_findings, as_json=False)
        print("--- [synergy] Correlaciones ---")
        if corr_findings:
            print_findings(corr_findings, as_json=False)
        else:
            print("Sin correlaciones críticas o de advertencia activas.")
        print(f"--- PIDs presentes en ambos análisis: {shared_pids if shared_pids else 'Ninguno'} ---")
    else:
        print_findings(vital_findings + net_findings + corr_findings, as_json=True)

    return 0


def build_parser() -> argparse.ArgumentParser:
    """Define los subcomandos de la CLI de BoneYard."""
    parser = argparse.ArgumentParser(
        prog="boneyard",
        description="BoneYard CLI: vitalguard (estabilidad) y sentinedge (red/procesos) sobre core/.",
    )
    parser.add_argument("--json", action="store_true", help="Salida en formato JSON")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_vital = subparsers.add_parser("vital", help="Audita memoria y procesos pesados")
    p_vital.add_argument(
        "--sim-avail-pct",
        type=float,
        default=None,
        help="Simula porcentaje de RAM disponible (ej. 8.0 para probar CRITICAL)",
    )

    subparsers.add_parser("sentinel", help="Audita sockets TCP/UDP IPv4/IPv6 y procesos asociados")
    subparsers.add_parser("synergy", help="Ejecuta vitalguard y sentinedge en conjunto")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "vital":
        return run_vitalguard(as_json=args.json, simulated_avail_pct=args.sim_avail_pct)
    if args.command == "sentinel":
        return run_sentinedge(as_json=args.json)
    if args.command == "synergy":
        return run_synergy(as_json=args.json)

    return 1


if __name__ == "__main__":
    sys.exit(main())
