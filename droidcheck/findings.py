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
    reasons: list[str]
    advice: str
    check: str = ""  # set by the scanner


@dataclass
class CheckResult:
    findings: list[Finding] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
