import json
from typing import Iterable, List
from core.models import Finding, Severity


SEVERITY_PREFIX = {
    Severity.INFO: "[INFO]",
    Severity.WARN: "[WARN]",
    Severity.CRIT: "[CRIT]",
}


def format_finding(finding: Finding) -> str:
    """Convierte un Finding en una línea legible para consola."""
    prefix = SEVERITY_PREFIX.get(finding.severity, "[INFO]")
    pid_part = f" (PID {finding.pid})" if finding.pid is not None else ""
    metric_part = f" [{finding.metric_value:.1f}]" if finding.metric_value is not None else ""
    return f"{prefix} ({finding.source}) {finding.title}{pid_part}{metric_part}: {finding.detail}"


def print_findings(findings: Iterable[Finding], as_json: bool = False) -> None:
    """Imprime una colección de hallazgos en formato texto o JSON."""
    items: List[Finding] = list(findings)
    if as_json:
        payload = [
            {
                "source": f.source,
                "severity": f.severity.value,
                "title": f.title,
                "detail": f.detail,
                "pid": f.pid,
                "metric_value": f.metric_value,
                "tags": f.tags,
            }
            for f in items
        ]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    if not items:
        print("[INFO] Sin hallazgos relevantes.")
        return

    for item in items:
        print(format_finding(item))
