from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    """Niveles de severidad compartidos entre vitalguard y sentinedge."""
    INFO = "INFO"
    WARN = "WARN"
    CRIT = "CRIT"


@dataclass
class Finding:
    """Hallazgo o alerta estándar generada por cualquiera de las apps."""
    source: str
    severity: Severity
    title: str
    detail: str
    pid: Optional[int] = None
    metric_value: Optional[float] = None
    tags: list[str] = field(default_factory=list)
