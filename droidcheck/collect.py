"""Copy evidence from a connected phone with adb.

Every command only reads. Nothing is installed or changed on the phone, and no
messages, photos, contacts or notifications are copied. Android itself asks the
person holding the unlocked phone to allow the connection.
"""

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .evidence import FILES, MANIFEST, sha256

COMMANDS = {
    "packages": ["dumpsys", "package"],
    "accessibility": ["dumpsys", "accessibility"],
    "device_policy": ["dumpsys", "device_policy"],
    "notification_listeners": ["settings", "get", "secure", "enabled_notification_listeners"],
}
PROPERTIES = {
    "model": "ro.product.model",
    "android": "ro.build.version.release",
    "security_patch": "ro.build.version.security_patch",
}
TIMEOUT = 120  # seconds


class CollectError(Exception):
    """Collection cannot go on. The message is shown to the user."""


def run_tool(program, arguments, stdin="", package=None):
    """Run a program and return its output. Never goes through a shell."""
    try:
        done = subprocess.run(
            [program, *arguments], input=stdin.encode(), capture_output=True, timeout=TIMEOUT
        )
    except FileNotFoundError:
        package = package or program
        raise CollectError(
            f"{program} is not installed. On Kali run: sudo apt install {package}"
        ) from None
    except subprocess.TimeoutExpired:
        raise CollectError(f"{program} {' '.join(arguments)} took too long.") from None
    if done.returncode != 0:
        message = done.stderr.decode("utf-8", errors="replace").strip()
        raise CollectError(f"{program}: {message or 'failed without a message'}")
    return done.stdout


def run_adb(arguments, stdin=""):
    return run_tool("adb", arguments, stdin)


def owner_agrees():
    print("Only continue if this is your phone, or its owner is with you and agrees.")
    try:
        answer = input('Type "yes" to continue: ')
    except EOFError:
        answer = ""
    if answer.strip().lower() == "yes":
        return True
    print('Stopped, because the answer was not "yes". The phone was not touched.')
    return False


def find_phone(serial=None):
    """Return the serial of the one phone to use."""
    lines = run_adb(["devices"]).decode("utf-8", errors="replace").splitlines()[1:]
    phones = dict(line.split("\t", 1) for line in lines if "\t" in line)
    if serial is None:
        if not phones:
            raise CollectError(
                "No phone is connected yet. Either run: python3 -m droidcheck pair\n"
                "or turn on USB debugging on the phone and plug it in with a cable."
            )
        if len(phones) > 1:
            raise CollectError("More than one phone found. Choose one with --serial.")
        serial = next(iter(phones))
    state = phones.get(serial, "missing").strip()
    if state == "unauthorized":
        raise CollectError("Unlock the phone, accept the USB debugging prompt, then try again.")
    if state != "device":
        raise CollectError(f"The phone {serial} is not ready (adb says: {state}).")
    return serial


def collect(output, serial=None):
    """Save the evidence into a new folder. Return a list of problems."""
    output = Path(output)
    if output.exists():
        raise CollectError(f"{output} already exists. Choose a new folder name.")
    serial = find_phone(serial)

    def shell(command):
        return run_adb(["-s", serial, "shell", *command])

    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    device = {
        name: shell(["getprop", prop]).decode("utf-8", errors="replace").strip()
        for name, prop in PROPERTIES.items()
    }
    output.mkdir(parents=True, mode=0o700)  # only your own user can open it
    problems, hashes = [], {}
    try:
        for name, command in COMMANDS.items():
            try:
                data = shell(command)
            except CollectError as error:
                # The app list is essential. A scan can go on without the others.
                if name == "packages":
                    raise
                problems.append(f"{name}: {error}")
                continue
            (output / FILES[name]).write_bytes(data)
            hashes[FILES[name]] = sha256(data)
    except BaseException:
        shutil.rmtree(output)  # we created it above, so this is only our partial copy
        raise

    manifest = {"collected_at": started, "device": device, "sha256": hashes, "problems": problems}
    (output / MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return problems
