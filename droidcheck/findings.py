"""What a check reports back."""

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Finding:
    severity: Severity
    package: str
    title: str
    reasons: list[str]  # the evidence, in plain words
    advice: str
    check: str = ""  # filled in by the scanner


@dataclass
class CheckResult:
    findings: list[Finding] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)  # gaps the reader must know about
