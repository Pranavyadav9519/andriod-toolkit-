"""Refresh the bundled stalkerware list.

    python3 tools/update_iocs.py

Downloads the Echap list and keeps only what droidcheck uses: app names,
signing certificates, file fingerprints, and the products they belong to. Nothing about you or your phone is sent.
"""

import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from droidcheck.iocs import BUNDLED, PATTERN, load_indicators  # noqa: E402

URL = (
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/"
    "master/generated/stalkerware.stix2"
)
KEEP = {
    "malware": ("type", "id", "name", "description"),
    "indicator": ("type", "id", "pattern"),
    "relationship": ("type", "id", "source_ref", "target_ref"),
}


def trim(bundle):
    objects = bundle["objects"]
    wanted = {
        o["id"] for o in objects if o["type"] == "indicator" and PATTERN.fullmatch(o["pattern"])
    }
    kept = [
        o
        for o in objects
        if o["type"] == "malware" or o["id"] in wanted or o.get("source_ref") in wanted
    ]
    return {
        "type": "bundle",
        "id": bundle["id"],
        "objects": [{key: o[key] for key in KEEP[o["type"]] if key in o} for o in kept],
    }


def main():
    with urllib.request.urlopen(URL, timeout=60) as response:
        bundle = trim(json.load(response))
    new = BUNDLED.with_suffix(".new")
    new.write_text(json.dumps(bundle, indent=0), encoding="utf-8")
    found = load_indicators(new)
    if min(len(found.names), len(found.certificates), len(found.files)) < 100:
        new.unlink()
        sys.exit("The download looks incomplete. Kept the old list.")
    new.replace(BUNDLED)
    print(
        f"Saved {len(found.names)} app names, {len(found.certificates)} certificates "
        f"and {len(found.files)} file fingerprints."
    )


if __name__ == "__main__":
    main()
