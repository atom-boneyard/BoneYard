from dataclasses import dataclass
import os
from typing import List

from core.proc_reader import read_proc_file

VIRTUAL_FS_TYPES = {
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "tmpfs",
    "cgroup",
    "cgroup2",
    "pstore",
    "bpf",
    "debugfs",
    "tracefs",
    "securityfs",
    "hugetlbfs",
    "mqueue",
    "fusectl",
    "configfs",
    "autofs",
    "overlay",
    "squashfs",
}


@dataclass
class DiskMountInfo:
    """Representa el uso de espacio en un punto de montaje real."""
    device: str
    mountpoint: str
    fstype: str
    total_mb: float
    free_mb: float
    used_percent: float


def get_disk_mounts(proc_mounts_path: str = "/proc/mounts") -> List[DiskMountInfo]:
    """Lee /proc/mounts y consulta capacidad/espacio libre de sistemas de archivos reales."""
    raw = read_proc_file(proc_mounts_path)
    if not raw:
        return []

    mounts: List[DiskMountInfo] = []
    seen_mounts = set()

    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue

        device, mountpoint, fstype = parts[0], parts[1], parts[2]
        if fstype in VIRTUAL_FS_TYPES or mountpoint in seen_mounts:
            continue
        if not mountpoint.startswith("/"):
            continue

        try:
            st = os.statvfs(mountpoint)
        except OSError:
            continue

        total_bytes = st.f_blocks * st.f_frsize
        avail_bytes = st.f_bavail * st.f_frsize
        if total_bytes <= 0:
            continue

        used_bytes = max(0, total_bytes - avail_bytes)
        total_mb = total_bytes / (1024.0 * 1024.0)
        free_mb = avail_bytes / (1024.0 * 1024.0)
        used_pct = (used_bytes / total_bytes) * 100.0

        seen_mounts.add(mountpoint)
        mounts.append(
            DiskMountInfo(
                device=device,
                mountpoint=mountpoint,
                fstype=fstype,
                total_mb=total_mb,
                free_mb=free_mb,
                used_percent=used_pct,
            )
        )

    return mounts
