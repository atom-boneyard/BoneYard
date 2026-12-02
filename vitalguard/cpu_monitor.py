from dataclasses import dataclass
import os
from typing import Optional

from core.proc_reader import read_proc_file


@dataclass
class CpuLoadSnapshot:
    """Representa una muestra de carga del sistema desde /proc/loadavg."""
    load_1m: float
    load_5m: float
    load_15m: float
    cpu_count: int

    @property
    def load_per_core_1m(self) -> float:
        """Carga de 1 minuto normalizada por núcleo lógico disponible."""
        cores = max(1, self.cpu_count)
        return self.load_1m / cores


def get_cpu_load_snapshot(proc_path: str = "/proc/loadavg") -> Optional[CpuLoadSnapshot]:
    """Lee /proc/loadavg y devuelve un CpuLoadSnapshot o None si no es legible."""
    raw = read_proc_file(proc_path)
    if not raw:
        return None

    parts = raw.strip().split()
    if len(parts) < 3:
        return None

    try:
        load_1m = float(parts[0])
        load_5m = float(parts[1])
        load_15m = float(parts[2])
    except ValueError:
        return None

    cpu_count = os.cpu_count() or 1
    return CpuLoadSnapshot(
        load_1m=load_1m,
        load_5m=load_5m,
        load_15m=load_15m,
        cpu_count=cpu_count,
    )
