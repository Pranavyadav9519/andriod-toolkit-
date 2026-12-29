"""Read the output of `adb shell dumpsys package`: one block of text per installed app."""

import re
from dataclasses import dataclass, field

PACKAGE = re.compile(r"^  Package \[([^\]]+)\]")
SHARED_USER = re.compile(r"^  SharedUser \[([^\]]+)\]")
USER = re.compile(r"^\s+User \d+:.*\binstalled=(true|false)")
GRANTED = re.compile(r"^\s+([\w.]+): granted=true\b")
PROPERTY = re.compile(r"^\s+(sharedUser|pkgFlags|installerPackageName|firstInstallTime|codePath)=(.*)$")


@dataclass
class App:
    name: str
    installer: str | None = None
    system: bool = False
    first_installed: str | None = None
    installed: bool = True
    granted: set[str] = field(default_factory=set)
    shared_user: str | None = None
    code_path: str | None = None  # where the app's files are on the phone


def parse_packages(text):
    """Return {package name: App}."""
    apps = {}
    shared_grants = {}  # shared user name -> granted permissions
    section = None
    app = None
    grants = None  # the set that "granted=true" lines currently go into
    seen_user = False

    for line in text.splitlines():
        # A line with no indent starts a new section and ends the previous one.
        if line and not line[0].isspace():
            section, app, grants = line.strip(), None, None
            continue

        if section == "Packages:" and (match := PACKAGE.match(line)):
            app = App(match.group(1))
            apps[app.name] = app
            grants = app.granted
            seen_user = False
            continue

        if section == "Shared users:" and (match := SHARED_USER.match(line)):
            grants = shared_grants.setdefault(match.group(1), set())
            continue

        if grants is None:
            continue

        if match := GRANTED.match(line):
            grants.add(match.group(1))
        elif app is None:
            continue
        elif match := USER.match(line):
            here = match.group(1) == "true"
            # Phones can have several users. Installed for any of them counts.
            app.installed = here or (seen_user and app.installed)
            seen_user = True
        elif match := PROPERTY.match(line):
            _set_property(app, *match.groups())

    # Apps that share a user ID also share permissions, and Android prints those
    # once under the shared user instead of under each app.
    for app in apps.values():
        app.granted |= shared_grants.get(app.shared_user, set())
    return apps


def _set_property(app, key, value):
    value = value.strip()
    if key == "pkgFlags":
        app.system = "SYSTEM" in value.strip("[]").split()
    elif key == "installerPackageName":
        app.installer = None if value in ("", "null") else value
    elif key == "firstInstallTime":
        app.first_installed = app.first_installed or value
    elif key == "codePath":
        app.code_path = value
    elif key == "sharedUser":
        # SharedUserSetting{cb92b86 android.uid.system/1000}
        match = re.search(r"\{\S+ ([^/}]+)/", value)
        app.shared_user = match.group(1) if match else None
