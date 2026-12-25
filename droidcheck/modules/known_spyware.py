"""Check 1: is any app on the published stalkerware list?"""

from ..findings import CheckResult, Finding, Severity


def check_known_spyware(phone):
    result = CheckResult()
    for app in phone.apps.values():
        indicator = phone.indicators.get(app.name)
        if indicator is None:
            continue

        reasons = [
            f'The package name matches "{indicator.family}" in {indicator.source}.',
            "Only the name was compared, so confirm it before you act on it.",
        ]
        if not app.installed:
            severity = Severity.MEDIUM
            title = f"Traces of a removed app: {indicator.family}"
            reasons.append("The app is not installed now, but Android still has a record of it.")
        elif app.system:
            severity = Severity.HIGH
            title = f"System app shares a name with {indicator.family}"
            reasons.append(
                "It is part of the phone's system software. It could be a manufacturer app "
                "with the same name, or spyware planted by someone with root access."
            )
        elif indicator.watchware:
            severity = Severity.HIGH
            title = f"Monitoring app installed: {indicator.family}"
            reasons.append("This kind of app is sold openly, for example as parental control.")
        else:
            severity = Severity.CRITICAL
            title = f"Known stalkerware installed: {indicator.family}"

        result.findings.append(
            Finding(
                severity,
                app.name,
                title,
                reasons,
                "Do not remove it yet. Read the safety note in this report first.",
            )
        )
    return result
