import json
import textwrap
from dataclasses import asdict

from . import __version__, seal

SAFETY_NOTE = (
    "If someone may be spying on you, removing the app can alert them and destroy "
    "evidence. Use a different, safe device to get help first: https://stopstalkerware.org"
)
LIMITS_NOTE = (
    "This scan cannot prove that a phone is clean. It only knows the published clues in "
    "its list and the warning signs described in the README."
)


def clean(text):
    """Strip control characters, app data could mess with the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def clean_lines(text):
    return "\n".join(clean(line) for line in str(text).split("\n"))


def seal_line(check):
    """One line about the seal, for the top of the report."""
    if check.state == seal.UNSEALED:
        return "Seal: none"
    if check.state != seal.GOOD:
        return "Seal: NOT TRUSTED, read the warnings about the evidence"
    made = check.statement
    line = f"Seal: good, made {made.get('sealed_at')} by {made.get('sealed_by')}"
    if made.get("case"):
        line += f", case {made['case']}"
    if not made.get("sealed_during_collection"):
        line += ", by hand and not during collection"
    return clean(line)


def as_text(result, evidence):
    lines = [f"droidcheck {__version__}", f"Evidence: {clean(evidence.source)}"]
    lines.append(seal_line(evidence.seal))
    if evidence.seal.code:
        lines.append(f"Seal code: {evidence.seal.code}")
    if evidence.device:
        lines.append(
            "Phone: " + ", ".join(f"{clean(k)} {clean(v)}" for k, v in evidence.device.items())
        )
    lines.append(f"Apps read: {len(result.phone.apps)}")
    known = result.phone.indicators
    lines.append(
        f"Spyware list: {len(known.names)} names, {len(known.certificates)} certificates, "
        f"{len(known.files)} file fingerprints"
    )
    lines.append("")

    if result.findings:
        lines.append(f"{len(result.findings)} finding(s), most serious first")
    else:
        lines.append("No findings.")
    for finding in result.findings:
        lines += ["", f"[{finding.severity.name}] {clean(finding.title)}"]
        lines.append(f"  App: {clean(finding.package)}")
        lines += [_wrap(clean(reason), "  - ") for reason in finding.reasons]
        lines.append(_wrap(clean(finding.advice), "  Next: "))

    for heading, items in (
        ("NOT CHECKED", result.not_checked),
        ("WARNINGS ABOUT THE EVIDENCE", evidence.warnings),
    ):
        if items:
            lines += ["", heading]
            lines += [_wrap(clean(item), "  - ") for item in items]

    lines += ["", _wrap(LIMITS_NOTE, "Limits: ")]
    if result.findings:
        lines.append(_wrap(SAFETY_NOTE, "Safety: "))
    return "\n".join(lines) + "\n"


def as_json(result, evidence):
    return json.dumps(
        {
            "version": __version__,
            "evidence": evidence.source,
            "seal": {"state": evidence.seal.state, "code": evidence.seal.code},
            "device": evidence.device,
            "apps_read": len(result.phone.apps),
            "indicators": {
                "names": len(result.phone.indicators.names),
                "certificates": len(result.phone.indicators.certificates),
                "files": len(result.phone.indicators.files),
            },
            "findings": [asdict(f) | {"severity": f.severity.name} for f in result.findings],
            "not_checked": result.not_checked,
            "warnings": evidence.warnings,
            "limits": LIMITS_NOTE,
        },
        indent=2,
    )


def _wrap(text, first):
    return textwrap.fill(
        text, 88, initial_indent=first, subsequent_indent=" " * len(first), break_long_words=False,
        break_on_hyphens=False,
    )
