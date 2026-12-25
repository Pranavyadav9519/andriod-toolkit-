"""Load indicators of compromise (IOCs): published clues that point to known spyware.

The files use STIX 2, the standard format that MVT and many research groups share.
This version uses one kind of indicator, the app's package name.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path

BUNDLED = Path(__file__).parent / "data" / "stalkerware.stix2"

APP_ID = re.compile(r"\[\s*app:id\s*=\s*'([^']+)'\s*\]")


@dataclass(frozen=True)
class Indicator:
    package: str
    family: str  # the spyware product the package belongs to
    watchware: bool  # openly sold monitoring apps, such as parental controls
    source: str


class IndicatorError(Exception):
    """An indicator file cannot be used. The message is shown to the user."""


def load_indicators(path):
    """Return ({package name: Indicator}, number of indicators of other kinds)."""
    path = Path(path)
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
        objects = [item for item in bundle["objects"] if isinstance(item, dict)]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise IndicatorError(f"{path} is not a readable STIX 2 file: {error}") from error

    malware = {o.get("id"): o for o in objects if o.get("type") == "malware"}
    family_of = {
        o.get("source_ref"): malware[o.get("target_ref")]
        for o in objects
        if o.get("type") == "relationship" and o.get("target_ref") in malware
    }

    found, unused = {}, 0
    for item in objects:
        if item.get("type") != "indicator":
            continue
        match = APP_ID.fullmatch(str(item.get("pattern", "")).strip())
        if not match:
            unused += 1
            continue
        family = family_of.get(item.get("id"), {})
        package = match.group(1)
        found[package] = Indicator(
            package=package,
            family=str(family.get("name") or "an unnamed threat"),
            watchware="watchware" in str(family.get("description", "")).lower(),
            source=path.name,
        )
    return found, unused
