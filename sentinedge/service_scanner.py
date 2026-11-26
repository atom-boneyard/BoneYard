import os
import re
from typing import Dict, List, Optional
from core.models import Finding, Severity
from core.proc_reader import ProcessInfo, get_process_info, list_pids
from sentinedge.socket_auditor import TcpSocketEntry, get_tcp_sockets

SOCKET_INODE_RE = re.compile(r"^socket:\[(\d+)\]$")

# Puertos comunes/esperados de ejemplo para evitar falsos positivos ruidosos
COMMON_PORTS = {22, 53, 80, 443, 631, 3306, 5432, 6379, 8080}


def map_inodes_to_pids() -> Dict[int, int]:
    """
    Recorre /proc/<pid>/fd/ para asociar cada inode de socket con su PID.
    """
    inode_to_pid: Dict[int, int] = {}
    for pid in list_pids():
        fd_dir = f"/proc/{pid}/fd"
        try:
            entries = os.listdir(fd_dir)
        except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
            continue

        for fd_name in entries:
            fd_path = f"{fd_dir}/{fd_name}"
            try:
                target = os.readlink(fd_path)
            except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
                continue

            match = SOCKET_INODE_RE.match(target)
            if match:
                inode = int(match.group(1))
                # Guardamos el primer PID que reclame el inode
                inode_to_pid.setdefault(inode, pid)

    return inode_to_pid


def audit_tcp_services(
    sockets: Optional[List[TcpSocketEntry]] = None,
    heavy_proc_mb: float = 200.0,
) -> List[Finding]:
    """
    Audita sockets TCP activos, asocia su proceso (PID) y genera Findings.
    Incluye sinergia básica alertando si un socket relevante pertenece a un proceso pesado.
    """
    active_sockets = sockets if sockets is not None else get_tcp_sockets()
    inode_map = map_inodes_to_pids()
    findings: List[Finding] = []

    for sock in active_sockets:
        pid = inode_map.get(sock.inode)
        proc: Optional[ProcessInfo] = get_process_info(pid) if pid is not None else None
        proc_name = proc.name if proc else "unknown"
        proc_mb = (proc.rss_kb / 1024.0) if proc else 0.0

        # 1. Puerto TCP en escucha (LISTEN)
        if sock.is_listening:
            exposed_all = sock.local_ip in ("0.0.0.0", "::")
            uncommon_port = sock.local_port not in COMMON_PORTS

            if exposed_all and uncommon_port:
                sev = Severity.CRIT
                title = "Exposed uncommon listening port"
            elif exposed_all or uncommon_port:
                sev = Severity.WARN
                title = "Listening TCP port detected"
            else:
                sev = Severity.INFO
                title = "Standard listening TCP port"

            detail = (
                f"{sock.local_ip}:{sock.local_port} (inode {sock.inode}) "
                f"by {proc_name} ({proc_mb:.1f} MB)"
            )
            tags = ["network", "tcp", "listen"]
            if proc_mb >= heavy_proc_mb:
                tags.append("heavy-resource")
                detail += " [also high RAM process]"

            findings.append(
                Finding(
                    source="sentinedge",
                    severity=sev,
                    title=title,
                    detail=detail,
                    pid=pid,
                    metric_value=float(sock.local_port),
                    tags=tags,
                )
            )

        # 2. Conexión saliente/activa hacia IP externa no loopback
        elif sock.remote_ip not in ("0.0.0.0", "127.0.0.1") and sock.remote_port > 0:
            sev = Severity.WARN if proc_mb >= heavy_proc_mb else Severity.INFO
            detail = (
                f"{sock.local_ip}:{sock.local_port} -> {sock.remote_ip}:{sock.remote_port} "
                f"by {proc_name} ({proc_mb:.1f} MB)"
            )
            tags = ["network", "tcp", "active-conn"]
            if proc_mb >= heavy_proc_mb:
                tags.append("heavy-resource")

            findings.append(
                Finding(
                    source="sentinedge",
                    severity=sev,
                    title="Active external TCP connection",
                    detail=detail,
                    pid=pid,
                    metric_value=float(sock.remote_port),
                    tags=tags,
                )
            )

    return findings
