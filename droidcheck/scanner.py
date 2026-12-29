from dataclasses import dataclass

from .evidence import EvidenceError
from .iocs import Indicators
from .modules import CHECKS
from .parsers.app_files import AppFile, parse_app_files
from .parsers.packages import App, is_cut_off, parse_names, parse_packages
from .parsers.special_access import (
    parse_accessibility,
    parse_device_admins,
    parse_notification_listeners,
)


@dataclass
class Phone:
    """None means that evidence was missing."""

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
        # don't report a phone as clean if nothing was read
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


def missing_data(evidence, phone):
    """Android cuts its answer short when the phone is slow. Don't let that pass silently."""
    gaps = []
    missing = parse_names(evidence.get("package_names") or "") - phone.apps.keys()
    if missing:
        gaps.append(f"{len(missing)} installed app(s) are not in the app list, so they were skipped.")
    if is_cut_off(evidence.get("packages")):
        gaps.append(
            "The app list looks cut off, so apps or permissions may be missing. "
            "Restart the phone, wait a few minutes and collect again."
        )
    for name in ("accessibility", "device_policy", "notification_listeners"):
        if "DUMP TIMEOUT" in (evidence.get(name) or ""):
            gaps.append(f"The {name} data is cut off. Collect again.")
    return gaps


def scan(evidence, indicators):
    phone = build_phone(evidence, indicators)
    findings, not_checked = [], missing_data(evidence, phone)
    for name, check in CHECKS.items():
        result = check(phone)
        for finding in result.findings:
            finding.check = name
        findings += result.findings
        not_checked += result.not_checked
    findings.sort(key=lambda f: (-f.severity, f.package, f.check))
    return ScanResult(phone, findings, not_checked)
