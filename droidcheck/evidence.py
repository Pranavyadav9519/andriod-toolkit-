"""Evidence: the text files a scan reads.

There are two ways to get evidence off a phone, and both end up here as the same
four pieces of text, so the rest of the program never needs to know which was used:

* a folder made by `droidcheck collect`
* an Android bug report .zip, which the phone can create by itself
"""

import hashlib
import json
import re
import zipfile
from pathlib import Path

# Name of the evidence -> file name inside a collected folder.
FILES = {
    "packages": "packages.txt",
    "accessibility": "accessibility.txt",
    "device_policy": "device_policy.txt",
    "notification_listeners": "notification_listeners.txt",
    "app_files": "app_files.json",  # not in bug reports
}

# Name of the evidence -> service name inside a bug report.
BUGREPORT_SERVICES = {
    "packages": "package",
    "accessibility": "accessibility",
    "device_policy": "device_policy",
    "notification_listeners": "notification",
}

MANIFEST = "manifest.json"
MAX_REPORT_BYTES = 1024 * 1024 * 1024  # refuse zips that unpack to more than 1 GB


class EvidenceError(Exception):
    """The evidence cannot be read at all. The message is shown to the user."""


class Evidence:
    def __init__(self, source, texts, device=None, warnings=None):
        self.source = str(source)
        self.texts = texts  # only holds the pieces that were found
        self.device = device or {}
        self.warnings = warnings or []

    def get(self, name):
        """Return the text, or None when this evidence is missing."""
        return self.texts.get(name)


def load(path):
    path = Path(path)
    if path.is_dir():
        return _load_folder(path)
    if path.is_file() and zipfile.is_zipfile(path):
        return _load_bugreport(path)
    if not path.exists():
        raise EvidenceError(
            f"There is no folder or file named {path} here yet.\n"
            "scan reads evidence that you collect first. The order is:\n"
            "  1. python3 -m droidcheck pair\n"
            f"  2. python3 -m droidcheck collect {path}\n"
            f"  3. python3 -m droidcheck scan {path}\n"
            "Or run python3 -m droidcheck and let it guide you."
        )
    raise EvidenceError(f"{path} is not a droidcheck folder or a bug report .zip.")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _load_folder(folder):
    texts, warnings = {}, []
    manifest = {}
    manifest_path = folder / MANIFEST
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except ValueError:
            manifest = None
        if not isinstance(manifest, dict):
            manifest = {}
            warnings.append(f"{MANIFEST} is damaged, so file fingerprints were not checked.")
    hashes = manifest.get("sha256")
    hashes = hashes if isinstance(hashes, dict) else {}
    device = manifest.get("device")
    device = device if isinstance(device, dict) else {}

    for name, filename in FILES.items():
        file = folder / filename
        if not file.is_file():
            continue
        data = file.read_bytes()
        if filename in hashes and hashes[filename] != sha256(data):
            warnings.append(f"{filename} was changed after it was collected.")
        texts[name] = data.decode("utf-8", errors="replace")

    if "packages" not in texts:
        raise EvidenceError(f"{folder} has no {FILES['packages']}, so there are no apps to check.")
    return Evidence(folder, texts, device, warnings)


def _load_bugreport(path):
    try:
        with zipfile.ZipFile(path) as archive:
            info = _main_report(archive)
            if info.file_size > MAX_REPORT_BYTES:
                raise EvidenceError(f"The report inside {path} is too large to read safely.")
            report = archive.read(info).decode("utf-8", errors="replace")
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError) as error:
        raise EvidenceError(f"{path} could not be read: {error}") from error

    texts = {}
    for name, service in BUGREPORT_SERVICES.items():
        section = extract_section(report, service)
        if section is not None:
            texts[name] = section
    if "packages" not in texts:
        raise EvidenceError(f"{path} has no list of installed apps. Is it an Android bug report?")

    device = {}
    for key, prop in (
        ("model", "ro.product.model"),
        ("android", "ro.build.version.release"),
        ("security_patch", "ro.build.version.security_patch"),
    ):
        found = re.search(rf"^\[{re.escape(prop)}\]: \[(.*)\]\s*$", report, re.MULTILINE)
        if found:
            device[key] = found.group(1)
    return Evidence(path, texts, device)


def _main_report(archive):
    """Find the big text file. main_entry.txt holds its name."""
    names = set(archive.namelist())
    if "main_entry.txt" in names:
        name = archive.read("main_entry.txt")[:1000].decode("utf-8", errors="replace").strip()
        if name in names:
            return archive.getinfo(name)
    candidates = [
        info
        for info in archive.infolist()
        if re.fullmatch(r"(bugreport|dumpstate)[^/]*\.txt", info.filename)
    ]
    if not candidates:
        raise EvidenceError("This .zip does not look like an Android bug report.")
    return max(candidates, key=lambda info: info.file_size)


def extract_section(report, service):
    """Cut one service's output out of a full bug report. None when it is absent."""
    start = re.compile(rf"DUMP OF SERVICE (?:(?:CRITICAL|HIGH|NORMAL) )?{re.escape(service)}:")
    lines = None
    for line in report.splitlines():
        if lines is None:
            if start.fullmatch(line.strip()):
                lines = []
        elif line.startswith("-" * 70) or re.match(r"-+ [\d.]+s was the duration of", line):
            break
        else:
            lines.append(line)
    return None if lines is None else "\n".join(lines)
