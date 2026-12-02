from typing import List, Tuple

from core.models import Finding, Severity
from core.proc_reader import ProcessInfo, get_process_info, list_pids
from vitalguard.cpu_monitor import get_cpu_load_snapshot
from vitalguard.disk_monitor import get_disk_mounts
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
    warn_load_per_core: float = 1.5,
    crit_load_per_core: float = 3.0,
    warn_disk_used_pct: float = 80.0,
    crit_disk_used_pct: float = 92.0,
) -> Tuple[str, List[Finding]]:
    """Evalúa el estado del sistema ('HEALTHY', 'STRAINED', 'CRITICAL') y genera hallazgos estructurados + CPU + disco + top de procesos por RSS."""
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
                detail=f"Only {avail_mb:.1f} MB ({avail_pct:.1f}%) available: high risk of freeze/swap thrashing",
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
                detail=f"{avail_mb:.1f} MB ({avail_pct:.1f}%) available: monitor heavy processes",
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

    # Carga de CPU desde /proc/loadavg normalizada por núcleo
    cpu_snap = get_cpu_load_snapshot()
    if cpu_snap is not None:
        per_core = cpu_snap.load_per_core_1m
        if per_core >= crit_load_per_core:
            cpu_sev = Severity.CRIT
            cpu_title = "Critical CPU load average"
            if state != "CRITICAL":
                state = "STRAINED"
        elif per_core >= warn_load_per_core:
            cpu_sev = Severity.WARN
            cpu_title = "Elevated CPU load average"
        else:
            cpu_sev = Severity.INFO
            cpu_title = "CPU load average normal"

        findings.append(
            Finding(
                source="vitalguard",
                severity=cpu_sev,
                title=cpu_title,
                detail=(
                    f"load1={cpu_snap.load_1m:.2f}, load5={cpu_snap.load_5m:.2f}, load15={cpu_snap.load_15m:.2f} "
                    f"across {cpu_snap.cpu_count} core(s) ({per_core:.2f}/core)"
                ),
                metric_value=round(per_core, 2),
                tags=["cpu", "load"],
            )
        )

    # Uso de disco en puntos de montaje reales
    for mount in get_disk_mounts():
        used_pct = mount.used_percent
        free_gb = mount.free_mb / 1024.0
        if used_pct >= crit_disk_used_pct:
            disk_sev = Severity.CRIT
            disk_title = "Critical disk space usage"
            state = "CRITICAL"
        elif used_pct >= warn_disk_used_pct:
            disk_sev = Severity.WARN
            disk_title = "Elevated disk space usage"
            if state != "CRITICAL":
                state = "STRAINED"
        else:
            disk_sev = Severity.INFO
            disk_title = "Disk space usage normal"

        findings.append(
            Finding(
                source="vitalguard",
                severity=disk_sev,
                title=disk_title,
                detail=(
                    f"{mount.mountpoint} ({mount.fstype}): {used_pct:.1f}% used, "
                    f"{free_gb:.2f} GB free ({mount.device})"
                ),
                metric_value=round(used_pct, 1),
                tags=["disk", "storage"],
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
