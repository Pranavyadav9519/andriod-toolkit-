"""Read app_files.json, the app fingerprints that `collect` makes."""

import json
from dataclasses import dataclass


@dataclass
class AppFile:
    sha256: str | None
    certificates: list[str]
    problem: str | None = None


def parse_app_files(text):
    """Return {package name: AppFile}, or None when the file is damaged."""
    try:
        return {
            str(name): AppFile(
                sha256=entry["sha256"],
                certificates=[str(value).lower() for value in entry["certificates"]],
                problem=entry.get("problem"),
            )
            for name, entry in json.loads(text).items()
        }
    except (ValueError, AttributeError, KeyError, TypeError):
        return None
