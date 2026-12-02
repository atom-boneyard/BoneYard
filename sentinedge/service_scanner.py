import os
import re
from typing import Dict, List, Optional

from core.models import Finding, Severity
from core.proc_reader import ProcessInfo, get_process_info, list_pids
from sentinedge.socket_auditor import (
    TcpSocketEntry,
    get_tcp6_sockets,
    get_tcp_sockets,
    get_udp6_sockets,
    get_udp_sockets,
)

SOCKET_INODE_RE = re.compile(r"^socket:\[(\d+)\]$")

# Puertos comunes/esperados de ejemplo para evitar falsos positivos ruidosos
COMMON_PORTS = {22, 53, 80, 443, 631, 3306, 5432, 6379, 8080}


def map_inodes_to_pids() -> Dict[int, int]:
    """Recorre /proc/<pid>/fd para asociar cada inode de socket con su PID."""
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


def _audit_socket_list(
    sockets: List[TcpSocketEntry],
    protocol: str,
    inode_map: Dict[int, int],
    heavy_proc_mb: float = 200.0,
) -> List[Finding]:
    """Genera Findings para una lista de sockets de un protocolo dado ('tcp', 'tcp6', 'udp', 'udp6')."""
    findings: List[Finding] = []
    is_udp = protocol.startswith("udp")

    for sock in sockets:
        pid = inode_map.get(sock.inode)
        proc: Optional[ProcessInfo] = get_process_info(pid) if pid is not None else None
        proc_name = proc.name if proc else "unknown"
        proc_mb = (proc.rss_kb / 1024.0) if proc else 0.0
        proto_upper = protocol.upper()

        # 1. Puerto en escucha (TCP LISTEN o socket UDP enlazado a puerto local sin destino remoto)
        is_bound_udp = is_udp and sock.local_port > 0 and sock.remote_port == 0
        if sock.is_listening or is_bound_udp:
            exposed_all = sock.local_ip in ("0.0.0.0", "::", "::ffff:0.0.0.0")
            uncommon_port = sock.local_port not in COMMON_PORTS

            if is_udp:
                sev = Severity.WARN if (exposed_all and uncommon_port) else Severity.INFO
                title = (
                    f"Exposed uncommon {proto_upper} port"
                    if (exposed_all and uncommon_port)
                    else f"Bound {proto_upper} port detected"
                )
                mode_tag = "udp-socket"
            else:
                if exposed_all and uncommon_port:
                    sev = Severity.CRIT
                    title = "Exposed uncommon listening port"
                elif exposed_all or uncommon_port:
                    sev = Severity.WARN
                    title = "Listening TCP port detected"
                else:
                    sev = Severity.INFO
                    title = "Standard listening TCP port"
                mode_tag = "listen"

            detail = (
                f"[{proto_upper}] {sock.local_ip}:{sock.local_port} (inode {sock.inode}) "
                f"by {proc_name} ({proc_mb:.1f} MB)"
            )
            tags = ["network", protocol, mode_tag]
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

        # 2. Conexión saliente/activa o destino remoto hacia IP externa no loopback
        elif (
            sock.remote_ip not in ("0.0.0.0", "127.0.0.1", "::", "::1", "::ffff:127.0.0.1")
            and sock.remote_port > 0
        ):
            sev = Severity.WARN if proc_mb >= heavy_proc_mb else Severity.INFO
            detail = (
                f"[{proto_upper}] {sock.local_ip}:{sock.local_port} -> {sock.remote_ip}:{sock.remote_port} "
                f"by {proc_name} ({proc_mb:.1f} MB)"
            )
            tags = ["network", protocol, "active-conn"]
            if proc_mb >= heavy_proc_mb:
                tags.append("heavy-resource")

            findings.append(
                Finding(
                    source="sentinedge",
                    severity=sev,
                    title=f"Active external {proto_upper} connection",
                    detail=detail,
                    pid=pid,
                    metric_value=float(sock.remote_port),
                    tags=tags,
                )
            )

    return findings


def audit_tcp_services(
    sockets: Optional[List[TcpSocketEntry]] = None,
    heavy_proc_mb: float = 200.0,
) -> List[Finding]:
    """Audita sockets TCP activos, asocia su proceso (PID) y genera Findings."""
    active_sockets = sockets if sockets is not None else get_tcp_sockets()
    inode_map = map_inodes_to_pids()
    return _audit_socket_list(active_sockets, "tcp", inode_map, heavy_proc_mb=heavy_proc_mb)


def audit_network_services(
    tcp_sockets: Optional[List[TcpSocketEntry]] = None,
    tcp6_sockets: Optional[List[TcpSocketEntry]] = None,
    udp_sockets: Optional[List[TcpSocketEntry]] = None,
    udp6_sockets: Optional[List[TcpSocketEntry]] = None,
    heavy_proc_mb: float = 200.0,
) -> List[Finding]:
    """Audita sockets TCP/UDP en IPv4 e IPv6, asocia su PID y genera Findings."""
    inode_map = map_inodes_to_pids()
    s_tcp = tcp_sockets if tcp_sockets is not None else get_tcp_sockets()
    s_tcp6 = tcp6_sockets if tcp6_sockets is not None else get_tcp6_sockets()
    s_udp = udp_sockets if udp_sockets is not None else get_udp_sockets()
    s_udp6 = udp6_sockets if udp6_sockets is not None else get_udp6_sockets()

    findings: List[Finding] = []
    findings.extend(_audit_socket_list(s_tcp, "tcp", inode_map, heavy_proc_mb=heavy_proc_mb))
    findings.extend(_audit_socket_list(s_tcp6, "tcp6", inode_map, heavy_proc_mb=heavy_proc_mb))
    findings.extend(_audit_socket_list(s_udp, "udp", inode_map, heavy_proc_mb=heavy_proc_mb))
    findings.extend(_audit_socket_list(s_udp6, "udp6", inode_map, heavy_proc_mb=heavy_proc_mb))
    return findings
