import os
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class ProcessInfo:
    """Representación ligera y compartida de un proceso en Linux."""
    pid: int
    name: str
    cmdline: str
    rss_kb: int = 0


def read_proc_file(path: str) -> Optional[str]:
    """
    Lee el contenido de un archivo en /proc de forma segura.
    Devuelve None si el proceso desapareció o no hay permisos de lectura.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
        return None


def list_pids() -> List[int]:
    """Obtiene todos los PIDs activos escaneando carpetas numéricas en /proc."""
    pids: List[int] = []
    try:
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                pids.append(int(entry))
    except OSError:
        pass
    return sorted(pids)


def get_process_info(pid: int) -> Optional[ProcessInfo]:
    """
    Construye un objeto ProcessInfo leyendo /proc/<pid>/comm, cmdline y status.
    """
    base_path = f"/proc/{pid}"
    raw_comm = read_proc_file(f"{base_path}/comm")
    if raw_comm is None:
        return None

    name = raw_comm.strip()

    raw_cmd = read_proc_file(f"{base_path}/cmdline")
    if raw_cmd:
        # En /proc/<pid>/cmdline los argumentos vienen separados por bytes nulos (\x00)
        cmdline = raw_cmd.replace("\x00", " ").strip()
    else:
        cmdline = f"[{name}]"  # Hilos internos del kernel no tienen cmdline

    rss_kb = 0
    raw_status = read_proc_file(f"{base_path}/status")
    if raw_status:
        for line in raw_status.splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    rss_kb = int(parts[1])
                break

    return ProcessInfo(pid=pid, name=name, cmdline=cmdline, rss_kb=rss_kb)
