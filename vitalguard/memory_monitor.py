from dataclasses import dataclass
from typing import Dict, Optional
from core.proc_reader import read_proc_file


@dataclass
class MemorySnapshot:
    """Fotografía ligera del estado de memoria del sistema en KB."""
    mem_total_kb: int
    mem_free_kb: int
    mem_available_kb: int
    swap_total_kb: int
    swap_free_kb: int

    @property
    def swap_used_kb(self) -> int:
        """Memoria swap actualmente ocupada en KB."""
        return max(0, self.swap_total_kb - self.swap_free_kb)

    @property
    def available_ratio(self) -> float:
        """Proporción (0.0 a 1.0) de memoria disponible respecto al total."""
        if self.mem_total_kb <= 0:
            return 0.0
        return self.mem_available_kb / self.mem_total_kb

    @property
    def available_percent(self) -> float:
        """Porcentaje de memoria disponible respecto al total."""
        return self.available_ratio * 100.0


def parse_meminfo(raw_text: str) -> Dict[str, int]:
    """Convierte el texto de /proc/meminfo en un diccionario {campo: valor_en_kb}."""
    values: Dict[str, int] = {}
    for line in raw_text.splitlines():
        parts = line.split(":")
        if len(parts) != 2:
            continue
        key = parts[0].strip()
        rest = parts[1].strip().split()
        if rest and rest[0].isdigit():
            values[key] = int(rest[0])
    return values


def get_memory_snapshot(proc_meminfo_path: str = "/proc/meminfo") -> Optional[MemorySnapshot]:
    """Lee /proc/meminfo y devuelve un MemorySnapshot o None si falla la lectura."""
    raw = read_proc_file(proc_meminfo_path)
    if not raw:
        return None

    data = parse_meminfo(raw)
    mem_total = data.get("MemTotal", 0)
    if mem_total <= 0:
        return None

    mem_free = data.get("MemFree", 0)
    # Si el kernel no expone MemAvailable (kernels muy antiguos), usamos MemFree como respaldo
    mem_available = data.get("MemAvailable", mem_free)
    swap_total = data.get("SwapTotal", 0)
    swap_free = data.get("SwapFree", 0)

    return MemorySnapshot(
        mem_total_kb=mem_total,
        mem_free_kb=mem_free,
        mem_available_kb=mem_available,
        swap_total_kb=swap_total,
        swap_free_kb=swap_free,
    )
