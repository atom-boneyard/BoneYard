from typing import List, Tuple
from core.models import Finding, Severity
from core.proc_reader import ProcessInfo, get_process_info, list_pids
from vitalguard.memory_monitor import MemorySnapshot


def get_top_memory_processes(limit: int = 3) -> List[ProcessInfo]:
    """Devuelve los procesos activos con mayor consumo de RAM física (rss_kb)."""
    procs: List[ProcessInfo] = []
    for pid in list_pids():
        info = get_process_info(pid)
        if info is not None and info.rss_kb > 0:
            procs.append(info)
    procs.sort(key=lambda p: p.rss_kb, reverse=True)
    return procs[:limit]


def evaluate_system_health(
    snap: MemorySnapshot,
    warn_avail_pct: float = 20.0,
    crit_avail_pct: float = 10.0,
    crit_avail_mb: float = 250.0,
    top_n: int = 3,
) -> Tuple[str, List[Finding]]:
    """
    Evalúa el estado del sistema ('HEALTHY', 'STRAINED', 'CRITICAL')
    y genera hallazgos estructurados + top de procesos por RSS.
    """
    findings: List[Finding] = []
    avail_pct = snap.available_percent
    avail_mb = snap.mem_available_kb / 1024.0

    # Determinar estado global y alerta principal de memoria
    if avail_pct <= crit_avail_pct or avail_mb <= crit_avail_mb:
        state = "CRITICAL"
        findings.append(
            Finding(
                source="vitalguard",
                severity=Severity.CRIT,
                title="Critical memory pressure",
                detail=f"Only {avail_mb:.1f} MB ({avail_pct:.1f}%) available; high risk of freeze/swap thrashing",
                metric_value=avail_pct,
                tags=["memory", "survival"],
            )
        )
    elif avail_pct <= warn_avail_pct:
        state = "STRAINED"
        findings.append(
            Finding(
                source="vitalguard",
                severity=Severity.WARN,
                title="Elevated memory pressure",
                detail=f"{avail_mb:.1f} MB ({avail_pct:.1f}%) available; monitor heavy processes",
                metric_value=avail_pct,
                tags=["memory", "survival"],
            )
        )
    else:
        state = "HEALTHY"
        findings.append(
            Finding(
                source="vitalguard",
                severity=Severity.INFO,
                title="Memory level healthy",
                detail=f"{avail_mb:.1f} MB ({avail_pct:.1f}%) available out of {snap.mem_total_kb / 1024.0:.1f} MB",
                metric_value=avail_pct,
                tags=["memory", "survival"],
            )
        )

    # Aviso si hay swap en uso
    if snap.swap_used_kb > 0:
        swap_mb = snap.swap_used_kb / 1024.0
        sev = Severity.CRIT if state == "CRITICAL" else Severity.WARN
        findings.append(
            Finding(
                source="vitalguard",
                severity=sev,
                title="Swap space active",
                detail=f"{swap_mb:.1f} MB of swap currently in use",
                metric_value=swap_mb,
                tags=["swap", "memory"],
            )
        )

    # Identificar procesos con mayor RSS para diagnóstico
    top_procs = get_top_memory_processes(limit=top_n)
    for proc in top_procs:
        proc_mb = proc.rss_kb / 1024.0
        findings.append(
            Finding(
                source="vitalguard",
                severity=Severity.INFO,
                title="Top RSS process",
                detail=f"{proc.name} ({proc_mb:.1f} MB) - {proc.cmdline[:80]}",
                pid=proc.pid,
                metric_value=proc_mb,
                tags=["process", "rss"],
            )
        )

    return state, findings
