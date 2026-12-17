"""Finding model and severity helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ["info", "low", "medium", "high", "critical"]


@dataclass
class Finding:
    check: str            # e.g. "services.ollama.unauthenticated"
    severity: str         # one of SEVERITIES
    title: str            # one plain-language line
    detail: str = ""      # what was observed
    fix: str = ""         # what to do about it
    target: str = ""      # host:port, file path or config path
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


def worst(findings: list[Finding]) -> str:
    if not findings:
        return "info"
    return max((f.severity for f in findings), key=severity_rank)
