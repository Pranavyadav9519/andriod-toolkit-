"""Check 1: is any app on the published stalkerware list?

Each app is compared in three ways: its name, the certificate of its maker, and its exact
file. The last two still work when spyware changes its name.
"""

from ..findings import CheckResult, Finding, Severity


def check_known_spyware(phone):
    result = CheckResult(not_checked=gaps(phone))
    known = phone.indicators
    for app in phone.apps.values():
        file = (phone.app_files or {}).get(app.name)
        by_name = known.names.get(app.name)
        by_file = known.files.get(file.sha256) if file else None
        by_maker = None
        if file:
            matches = [known.certificates.get(value) for value in file.certificates]
            by_maker = next((match for match in matches if match), None)

        match = by_file or by_maker or by_name
        if match is None:
            continue

        reasons = []
        if by_file:
            reasons.append(f'The file is an exact copy of a known sample of "{by_file.family}".')
        if by_maker:
            reasons.append(f'It is signed with the same certificate as "{by_maker.family}".')
        if by_name:
            reasons.append(f'The package name matches "{by_name.family}".')
        if match is by_name:
            if file and file.certificates:
                reasons.append(
                    "Its certificate is not on the list. It could be another version, or a "
                    "different app that uses the same name."
                )
            else:
                reasons.append("Only the name was compared, so confirm it before you act on it.")

        severity, title = rate(app, match, reasons)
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


def rate(app, match, reasons):
    if not app.installed:
        reasons.append("The app is not installed now, but Android still has a record of it.")
        return Severity.MEDIUM, f"Traces of a removed app: {match.family}"
    if app.system:
        reasons.append(
            "It is part of the phone's system software. It could be a manufacturer app "
            "with the same name, or spyware planted by someone with root access."
        )
        return Severity.HIGH, f"System app shares a name with {match.family}"
    if match.watchware:
        reasons.append("This kind of app is sold openly, for example as parental control.")
        return Severity.HIGH, f"Monitoring app installed: {match.family}"
    return Severity.CRITICAL, f"Known stalkerware installed: {match.family}"


def gaps(phone):
    if phone.app_files is None:
        return [
            "App certificates and file fingerprints: not in this evidence, so spyware that "
            "changed its name could be missed. Bug reports never have them. Use collect."
        ]
    unread = [
        app.name
        for app in phone.apps.values()
        if app.installed and not app.system
        and (app.name not in phone.app_files or phone.app_files[app.name].problem)
    ]
    if not unread:
        return []
    shown = ", ".join(unread[:5]) + (", and more" if len(unread) > 5 else "")
    return [f"Certificate or fingerprint of {len(unread)} app(s): could not be read. {shown}."]
