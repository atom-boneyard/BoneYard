import json
import os
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from core.models import Finding, Severity
from core.proc_reader import ProcessInfo
from vitalguard.memory_monitor import MemorySnapshot

DEFAULT_STATE_PATH = "/tmp/boneyard_vital_state.json"


@dataclass
class TrendSummary:
    """Resumen de tendencia y comparación frente a línea base."""
    samples_count: int
    delta_avail_mb: Optional[float]
    rate_mb_per_min: Optional[float]
    direction: str  # "rising", "stable", "falling", "fast-drop", "initial"
    baseline_delta_mb: Optional[float]


def _load_state(state_path: str) -> Dict:
    """Carga el historial ligero y la línea base desde disco de forma segura."""
    if not os.path.exists(state_path):
        return {"samples": [], "baseline": None}
    try:
        with open(state_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            return {"samples": [], "baseline": None}
        samples = data.get("samples", [])
        baseline = data.get("baseline")
        return {
            "samples": samples if isinstance(samples, list) else [],
            "baseline": baseline if isinstance(baseline, dict) else None,
        }
    except (OSError, ValueError, TypeError):
        return {"samples": [], "baseline": None}


def _save_state(state_path: str, data: Dict) -> None:
    """Guarda el estado ligero en disco sin romper si el entorno es restringido."""
    try:
        parent = os.path.dirname(state_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(state_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
    except OSError:
        pass


def save_baseline(
    snap: MemorySnapshot,
    top_procs: Optional[List[ProcessInfo]] = None,
    state_path: str = DEFAULT_STATE_PATH,
) -> None:
    """Guarda el estado actual como línea base de referencia."""
    state = _load_state(state_path)
    state["baseline"] = {
        "ts": time.time(),
        "mem_available_kb": snap.mem_available_kb,
        "avail_pct": snap.available_percent,
        "top_pids": [p.pid for p in (top_procs or [])],
    }
    _save_state(state_path, state)


def record_and_analyze_trend(
    snap: MemorySnapshot,
    top_procs: Optional[List[ProcessInfo]] = None,
    max_samples: int = 6,
    fast_drop_mb_per_min: float = 80.0,
    state_path: str = DEFAULT_STATE_PATH,
) -> Tuple[TrendSummary, List[Finding]]:
    """
    Registra una muestra ligera, calcula la tendencia de memoria disponible
    y devuelve TrendSummary + Findings de tendencia/baseline.
    """
    state = _load_state(state_path)
    samples: List[Dict] = state["samples"]
    now = time.time()
    avail_mb = snap.mem_available_kb / 1024.0

    prev_sample = samples[-1] if samples else None
    delta_mb: Optional[float] = None
    rate_mb_min: Optional[float] = None
    direction = "initial"

    if prev_sample is not None:
        prev_avail_mb = float(prev_sample.get("mem_available_kb", snap.mem_available_kb)) / 1024.0
        prev_ts = float(prev_sample.get("ts", now))
        delta_mb = avail_mb - prev_avail_mb
        elapsed_min = max((now - prev_ts) / 60.0, 1.0 / 60.0)  # mínimo 1 segundo
        rate_mb_min = delta_mb / elapsed_min

        if delta_mb < -5.0 and rate_mb_min <= -abs(fast_drop_mb_per_min):
            direction = "fast-drop"
        elif delta_mb < -5.0:
            direction = "falling"
        elif delta_mb > 5.0:
            direction = "rising"
        else:
            direction = "stable"

    # Guardar muestra acotada
    samples.append(
        {
            "ts": now,
            "mem_available_kb": snap.mem_available_kb,
            "avail_pct": snap.available_percent,
            "top_procs": [
                {"pid": p.pid, "name": p.name, "rss_kb": p.rss_kb}
                for p in (top_procs or [])[:5]
            ],
        }
    )
    state["samples"] = samples[-max(2, max_samples):]

    # Comparar contra línea base si existe
    baseline_delta_mb: Optional[float] = None
    baseline = state.get("baseline")
    if isinstance(baseline, dict) and "mem_available_kb" in baseline:
        base_avail_mb = float(baseline["mem_available_kb"]) / 1024.0
        baseline_delta_mb = avail_mb - base_avail_mb

    _save_state(state_path, state)

    summary = TrendSummary(
        samples_count=len(state["samples"]),
        delta_avail_mb=delta_mb,
        rate_mb_per_min=rate_mb_min,
        direction=direction,
        baseline_delta_mb=baseline_delta_mb,
    )

    findings: List[Finding] = []
    if delta_mb is not None and rate_mb_min is not None:
        if direction == "fast-drop":
            findings.append(
                Finding(
                    source="vitalguard",
                    severity=Severity.WARN,
                    title="Rapid memory drop detected",
                    detail=(
                        f"Available RAM changed by {delta_mb:+.1f} MB "
                        f"({rate_mb_min:+.1f} MB/min); monitor heavy processes"
                    ),
                    metric_value=round(avail_mb, 1),
                    tags=["memory", "trend", "proactive"],
                )
            )
        elif direction in ("falling", "rising"):
            findings.append(
                Finding(
                    source="vitalguard",
                    severity=Severity.INFO,
                    title="Memory trend observed",
                    detail=(
                        f"Direction: {direction} ({delta_mb:+.1f} MB since last check, "
                        f"{rate_mb_min:+.1f} MB/min)"
                    ),
                    metric_value=round(avail_mb, 1),
                    tags=["memory", "trend"],
                )
            )

    if baseline_delta_mb is not None and abs(baseline_delta_mb) >= 50.0:
        sev = Severity.WARN if baseline_delta_mb <= -250.0 else Severity.INFO
        findings.append(
            Finding(
                source="vitalguard",
                severity=sev,
                title="Deviation from memory baseline",
                detail=f"Available RAM is {baseline_delta_mb:+.1f} MB vs saved baseline",
                metric_value=round(baseline_delta_mb, 1),
                tags=["memory", "baseline"],
            )
        )

    return summary, findings
