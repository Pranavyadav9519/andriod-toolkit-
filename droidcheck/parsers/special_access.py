"""Find which apps hold Android's three most powerful "special access" switches.

Each function returns a set of package names, or None when the text does not have
the expected layout. None means "could not check", which is not the same as "none".
"""

import re

# A component is written package/class, for example com.example.app/.MyService
COMPONENT = re.compile(r"([A-Za-z][\w]*(?:\.\w+)+)/[\w.$]+")


def parse_accessibility(text):
    """Apps that can read the screen and press buttons. From `dumpsys accessibility`."""
    found = None
    # The list can sit on one line or spread over several, so read up to the next
    # "... services:" heading instead of relying on line breaks.
    pattern = re.compile(
        r"^\s*enabled services\s*:\s*\{(.*?)(?=^\s*\w+ services\s*:|^\s*\}\s*$|^\S|\Z)",
        re.IGNORECASE | re.MULTILINE | re.DOTALL,
    )
    for match in pattern.finditer(text):
        found = (found or set()) | set(COMPONENT.findall(match.group(1)))
    return found


def parse_device_admins(text):
    """Apps that can lock the phone or resist removal. From `dumpsys device_policy`."""
    found = None
    heading_indent = None
    admin_indent = None
    for line in text.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if line.strip().startswith("Enabled Device Admins"):
            found = found or set()
            heading_indent, admin_indent = indent, None
            continue
        if heading_indent is None:
            continue
        if indent <= heading_indent:
            heading_indent = None
            continue
        match = re.fullmatch(COMPONENT.pattern + ":", line.strip())
        if match and admin_indent in (None, indent):
            admin_indent = indent
            found.add(match.group(1))
    return found


def parse_notification_listeners(text):
    """Apps that can read every notification, including message previews.

    Accepts the setting saved by `collect`, or the notification section of a bug report.
    """
    if "enabled for current profiles:" not in text:
        value = text.strip()
        if value in ("", "null"):
            return set()
        parts = [part for part in value.split(":") if part]
        matches = [COMPONENT.fullmatch(part.strip()) for part in parts]
        return {m.group(1) for m in matches} if all(matches) else None

    found = None
    reading = False
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"All notification listeners \(\d+\) enabled for current profiles:", stripped):
            found, reading = found or set(), True
        elif reading:
            match = re.fullmatch(r"ComponentInfo\{" + COMPONENT.pattern + r"\}", stripped)
            if match:
                found.add(match.group(1))
            else:
                reading = False
    return found
