"""Copy evidence from a connected phone with adb.

Every command only reads. Nothing is installed or changed on the phone, and no
messages, photos, contacts or notifications are copied. Android itself asks the
person holding the unlocked phone to allow the connection.
"""

import io
import json
import re
import shlex
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .apk import ApkError, certificate_sha1s
from .evidence import FILES, MANIFEST, sha256
from .parsers.packages import parse_packages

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
APP_PATH = re.compile(r"/[\w~=./+-]+")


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


class PhoneFile(io.RawIOBase):
    """A file that stays on the phone. Only the parts that are asked for are copied."""

    def __init__(self, serial, path):
        self.serial, self.path, self.position = serial, shlex.quote(path), 0
        self.size = int(self.run(f"stat -c %s {self.path}"))

    def run(self, command):
        # exec-out returns the bytes untouched, where shell can alter line endings.
        return run_adb(["-s", self.serial, "exec-out", command])

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        start = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: self.size}[whence]
        if start + offset < 0:
            raise OSError("cannot go before the start of the file")
        self.position = start + offset
        return self.position

    def readinto(self, buffer):
        count = min(len(buffer), self.size - self.position)
        if count <= 0:
            return 0
        data = self.run(f"tail -c +{self.position + 1} {self.path} | head -c {count}")
        if len(data) != count:
            raise OSError("the phone returned an incomplete part of the file")
        buffer[:count] = data
        self.position += count
        return count


def app_fingerprints(serial, packages_text):
    """Fingerprint the file of every app that did not come with the phone."""
    apps = [
        app
        for app in parse_packages(packages_text).values()
        if app.installed and not app.system and app.code_path
    ]
    found = {}
    for number, app in enumerate(apps, 1):
        print(f"\rReading app {number} of {len(apps)}", end="", flush=True)
        path = app.code_path
        if not path.endswith(".apk"):
            path += "/base.apk"
        entry = {"sha256": None, "certificates": [], "problem": None}
        found[app.name] = entry
        try:
            if not APP_PATH.fullmatch(path):
                raise ApkError("unusual file path")
            file = PhoneFile(serial, path)
            answer = file.run(f"sha256sum {file.path}").decode("ascii", errors="replace")
            if not re.match(r"[0-9a-f]{64}\s", answer):
                raise ApkError("the phone could not fingerprint the file")
            entry["sha256"] = answer[:64]
            entry["certificates"] = certificate_sha1s(io.BufferedReader(file, 256 * 1024))
        except (CollectError, ApkError, OSError, ValueError) as error:
            entry["problem"] = str(error)
    if apps:
        print()
    return json.dumps(found, indent=1).encode()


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

    def save(name, data):
        (output / FILES[name]).write_bytes(data)
        hashes[FILES[name]] = sha256(data)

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
            save(name, data)
        packages_text = (output / FILES["packages"]).read_text("utf-8", errors="replace")
        save("app_files", app_fingerprints(serial, packages_text))
    except BaseException:
        shutil.rmtree(output)  # we created it above, so this is only our partial copy
        raise

    manifest = {"collected_at": started, "device": device, "sha256": hashes, "problems": problems}
    (output / MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return problems
