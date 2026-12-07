from dataclasses import dataclass, asdict
from enum import IntEnum
from pathlib import Path


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Finding:
    rule_id: str       # e.g. "PKG-001" (see docs/heuristics.md)
    title: str
    severity: Severity
    file: str          # path relative to package root
    evidence: str      # SHORT snippet only (truncate to ~120 chars)
    explanation: str   # why this matters, in YOUR words
    mitre: str = ""    # optional ATT&CK technique id, e.g. "T1195.002"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


@dataclass
class PackageContext:
    root: Path
    manifest: dict
    files: list  # list[Path]: text-like files safe to read (never executed)
