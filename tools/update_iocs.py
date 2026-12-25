"""Refresh the bundled stalkerware list.

    python3 tools/update_iocs.py

Downloads the Echap list and keeps only what droidcheck uses: app names and the
products they belong to. Nothing about you or your phone is sent.
"""

import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from droidcheck.iocs import APP_ID, BUNDLED, load_indicators  # noqa: E402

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
        o["id"] for o in objects if o["type"] == "indicator" and APP_ID.fullmatch(o["pattern"])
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
    count = len(load_indicators(new)[0])
    if count < 100:
        new.unlink()
        sys.exit(f"Only {count} app names in the download. Kept the old list.")
    new.replace(BUNDLED)
    print(f"Saved {count} app names.")


if __name__ == "__main__":
    main()
