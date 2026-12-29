"""Load indicators of compromise (IOCs): published clues that point to known spyware.

The files use STIX 2, the standard format that MVT and many research groups share.
Three kinds are used, from weakest to strongest clue: the app's package name, the
certificate of whoever signed it, and the exact fingerprint of its file.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

BUNDLED = Path(__file__).parent / "data" / "stalkerware.stix2"

PATTERN = re.compile(
    r"\[\s*(app:id|app:cert\.sha1|file:hashes\.(?:sha256|'SHA-256'))\s*=\s*'([^']+)'\s*\]"
)


@dataclass(frozen=True)
class Indicator:
    family: str  # the spyware product it belongs to
    watchware: bool  # openly sold monitoring apps, such as parental controls
    source: str


@dataclass
class Indicators:
    names: dict[str, Indicator] = field(default_factory=dict)
    certificates: dict[str, Indicator] = field(default_factory=dict)  # SHA-1, lower case
    files: dict[str, Indicator] = field(default_factory=dict)  # SHA-256, lower case
    unused: int = 0  # indicators of kinds that droidcheck cannot check yet

    def add(self, other):
        self.names |= other.names
        self.certificates |= other.certificates
        self.files |= other.files
        self.unused += other.unused


class IndicatorError(Exception):
    """An indicator file cannot be used. The message is shown to the user."""


def load_indicators(path):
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

    found = Indicators()
    for item in objects:
        if item.get("type") != "indicator":
            continue
        match = PATTERN.fullmatch(str(item.get("pattern", "")).strip())
        if not match:
            found.unused += 1
            continue
        family = family_of.get(item.get("id"), {})
        indicator = Indicator(
            family=str(family.get("name") or "an unnamed threat"),
            watchware="watchware" in str(family.get("description", "")).lower(),
            source=path.name,
        )
        kind, value = match.groups()
        if kind == "app:id":
            found.names[value] = indicator
        elif kind == "app:cert.sha1":
            found.certificates[value.lower()] = indicator
        else:
            found.files[value.lower()] = indicator
    return found
