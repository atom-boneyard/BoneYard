import argparse
import sys
from core.reporter import print_findings
from sentinedge.service_scanner import audit_tcp_services
from vitalguard.health_evaluator import evaluate_system_health
from vitalguard.memory_monitor import MemorySnapshot, get_memory_snapshot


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
    """Ejecuta la auditoría de sockets TCP y procesos asociados."""
    findings = audit_tcp_services()
    if not as_json:
        print("=== SENTINEDGE | Auditoría TCP y Procesos ===")
    print_findings(findings, as_json=as_json)
    return 0


def run_synergy(as_json: bool = False) -> int:
    """Ejecuta ambas herramientas sobre el mismo esqueleto y destaca PIDs compartidos."""
    snap = get_memory_snapshot()
    state, vital_findings = evaluate_system_health(snap)
    net_findings = audit_tcp_services()

    vital_pids = {f.pid for f in vital_findings if f.pid is not None}
    net_pids = {f.pid for f in net_findings if f.pid is not None}
    shared_pids = sorted(vital_pids.intersection(net_pids))

    if not as_json:
        print(f"=== BONE-YARD SINERGIA | Estado del sistema: {state} ===")
        print("--- [vitalguard] Recursos y procesos ---")
        print_findings(vital_findings, as_json=False)
        print("--- [sentinedge] Puertos y conexiones ---")
        print_findings(net_findings, as_json=False)
        print(f"--- PIDs presentes en ambos análisis: {shared_pids if shared_pids else 'Ninguno'} ---")
    else:
        print_findings(vital_findings + net_findings, as_json=True)

    return 0


def build_parser() -> argparse.ArgumentParser:
    """Define los subcomandos de la CLI de BoneYard."""
    parser = argparse.ArgumentParser(
        prog="boneyard",
        description="BoneYard CLI: vitalguard (estabilidad) y sentinedge (red/procesos) sobre core/",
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

    subparsers.add_parser("sentinel", help="Audita sockets TCP y procesos asociados")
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
