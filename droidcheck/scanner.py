"""Run every check against one phone's evidence."""

from dataclasses import dataclass

from .evidence import EvidenceError
from .iocs import Indicators
from .modules import CHECKS
from .parsers.app_files import AppFile, parse_app_files
from .parsers.packages import App, parse_packages
from .parsers.special_access import (
    parse_accessibility,
    parse_device_admins,
    parse_notification_listeners,
)


@dataclass
class Phone:
    """Everything the checks may look at. None means the evidence was missing."""

    apps: dict[str, App]
    accessibility: set[str] | None
    device_admins: set[str] | None
    notification_listeners: set[str] | None
    app_files: dict[str, AppFile] | None
    indicators: Indicators


@dataclass
class ScanResult:
    phone: Phone
    findings: list
    not_checked: list[str]


def build_phone(evidence, indicators):
    apps = parse_packages(evidence.get("packages") or "")
    if not apps:
        # Never let unreadable evidence look like a clean phone.
        raise EvidenceError("No apps could be read from the evidence, so nothing was checked.")

    def parse(name, parser):
        text = evidence.get(name)
        return None if text is None else parser(text)

    return Phone(
        apps=apps,
        accessibility=parse("accessibility", parse_accessibility),
        device_admins=parse("device_policy", parse_device_admins),
        notification_listeners=parse("notification_listeners", parse_notification_listeners),
        app_files=parse("app_files", parse_app_files),
        indicators=indicators,
    )


def scan(evidence, indicators):
    phone = build_phone(evidence, indicators)
    findings, not_checked = [], []
    for name, check in CHECKS.items():
        result = check(phone)
        for finding in result.findings:
            finding.check = name
        findings += result.findings
        not_checked += result.not_checked
    findings.sort(key=lambda f: (-f.severity, f.package, f.check))
    return ScanResult(phone, findings, not_checked)
