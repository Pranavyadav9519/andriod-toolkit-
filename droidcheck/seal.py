"""Seal evidence so later changes show up.

A seal lists every file with its SHA-256, signed with your own key by ssh-keygen. The key is kept
outside the evidence. The seal code is a short fingerprint of the seal, to write on paper.
"""

import base64
import getpass
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

SEAL = "seal.txt"
KEY = "seal_key"
NAMESPACE = "droidcheck-seal"  # a signature made for something else won't pass
SIGNATURE = b"-----BEGIN SSH SIGNATURE-----"
PUBLIC_KEY = re.compile(r"(ssh-ed25519 [A-Za-z0-9+/=]+)(\s.*)?")

GOOD = "good"
BROKEN = "broken"
UNSEALED = "unsealed"
UNKNOWN = "unknown"  # can't tell who made it


class SealError(Exception):
    pass


@dataclass
class SealCheck:
    state: str
    problems: list[str] = field(default_factory=list)
    statement: dict = field(default_factory=dict)
    code: str = ""

    def sha256_of(self, name):
        return self.statement.get("files", {}).get(name, {}).get("sha256")


def keys_folder():
    return Path(os.environ.get("DROIDCHECK_KEYS") or Path.home() / ".config" / "droidcheck")


def seal_path(target):
    target = Path(target)
    return target / SEAL if target.is_dir() else target.with_name(target.name + ".seal")


def ssh_keygen(arguments, stdin=b"", capture=True):
    try:
        done = subprocess.run(
            ["ssh-keygen", *map(str, arguments)],
            **({"input": stdin, "capture_output": True} if capture else {}),
        )
    except FileNotFoundError:
        raise SealError(
            "ssh-keygen is not installed. On Kali run: sudo apt install openssh-client"
        ) from None
    return done


def make_key(keys=None, passphrase=None):
    """Create the signing key. With no passphrase given, ssh-keygen asks for one."""
    path = Path(keys or keys_folder()) / KEY
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    arguments = ["-q", "-t", "ed25519", "-C", "droidcheck", "-f", path]
    if passphrase is None:
        print("\nFirst time: making your sealing key. Choose a passphrase and remember it.")
        print("Nothing shows on the screen while you type it. That is normal.")
        print("You need it for every seal. Without one, anyone who copies the key can fake a seal.")
        done = ssh_keygen(arguments, capture=False)
    else:
        done = ssh_keygen([*arguments, "-N", passphrase])
    if done.returncode != 0 or not path.is_file():
        raise SealError("The sealing key could not be made.")
    return path


def list_files(target):
    """Size and SHA-256 of every file, by name. None for links and other odd things."""
    target = Path(target)
    if not target.is_dir():
        return {target.name: fingerprint(target)}

    def stop(error):
        raise SealError(f"Could not read all of the evidence: {error}")

    found = {}
    for folder, folders, names in os.walk(target, onerror=stop):
        # linked folders are listed but not entered
        links = [name for name in folders if (Path(folder) / name).is_symlink()]
        for name in names + links:
            path = Path(folder) / name
            if path != target / SEAL:
                found[path.relative_to(target).as_posix()] = fingerprint(path)
    return dict(sorted(found.items()))


def fingerprint(path):
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        with path.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
            return {"bytes": file.tell(), "sha256": digest}
    except OSError as error:
        raise SealError(f"Could not read all of the evidence: {error}") from error


def seal_code(statement):
    # 160 bits, so two folders with the same code can't realistically be prepared in advance
    text = base64.b32encode(hashlib.sha256(statement).digest()[:20]).decode()
    return "-".join(text[i : i + 4] for i in range(0, len(text), 4))


def same_code(one, other):
    return re.sub(r"[\s-]", "", one).upper() == re.sub(r"[\s-]", "", other).upper()


def seal(target, by=None, case=None, collected_now=False, keys=None):
    """Write the seal and return its code."""
    target = Path(target)
    if not target.exists():
        raise SealError(f"There is no folder or file named {target}.")
    path = seal_path(target)
    if path.exists() or path.is_symlink():
        # sealing again would hide changes
        raise SealError(f"{target} is already sealed. To check it, use verify.")
    files = list_files(target)
    odd = [name for name, entry in files.items() if entry is None]
    if odd:
        raise SealError(f"{odd[0]} is a link or not a normal file, so it can't be sealed.")
    if not files:
        raise SealError(f"{target} is empty.")

    key = Path(keys or keys_folder()) / KEY
    if not key.is_file():
        make_key(keys, None if sys.stdin.isatty() else "")
    statement = {
        "format": 1,
        "tool": f"droidcheck {__version__}",
        "name": target.resolve().name,
        "case": case or "",
        "sealed_by": by or getpass.getuser(),
        "sealed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sealed_during_collection": collected_now,
        "files": files,
    }
    text = json.dumps(statement, indent=1).encode() + b"\n"
    done = ssh_keygen(["-Y", "sign", "-f", key, "-n", NAMESPACE], text)
    if done.returncode != 0 or not done.stdout.startswith(SIGNATURE):
        reason = done.stderr.decode("utf-8", errors="replace").strip()
        raise SealError(f"Signing failed, maybe a wrong passphrase. ssh-keygen said: {reason}")
    with path.open("xb") as file:
        file.write(text + done.stdout)
    return seal_code(text)


def check(target, key=None, code=None, keys=None):
    """Compare evidence with its seal. key is someone else's public key file."""
    path = seal_path(target)
    if not path.is_file() or path.is_symlink():
        problems = ["This evidence has no seal, so nobody can tell if it was changed."]
        if code:
            problems.append("You have a seal code for it, so its seal was removed.")
        return SealCheck(BROKEN if code else UNSEALED, problems)

    text, marker, rest = path.read_bytes().partition(SIGNATURE)
    result = SealCheck(GOOD, code=seal_code(text))
    try:
        statement = json.loads(text)
        files = statement["files"]
        if statement["format"] != 1 or not all(
            isinstance(entry["sha256"], str) for entry in files.values()
        ):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        result.state = BROKEN
        result.problems.append("The seal is damaged or was edited.")
        return result
    result.statement = statement

    signer = _signer(text, marker + rest, _public_key(key, keys))
    if signer == BROKEN:
        result.state = BROKEN
        result.problems.append("The seal was edited after it was signed.")
    elif signer == UNKNOWN:
        result.state = UNKNOWN
        result.problems.append(
            "The seal was made with a key this computer does not know. It may be fake. If "
            "someone else sealed it, get their public key from them and use --key."
        )

    now = list_files(target)
    if not Path(target).is_dir() and len(files) == 1:
        now = dict(zip(files, now.values()))  # a renamed .zip is still the same evidence
    changes = [f"{name} was deleted after sealing." for name in files if name not in now]
    for name, entry in now.items():
        if name not in files:
            changes.append(f"{name} was added after sealing.")
        elif entry is None:
            changes.append(f"{name} was replaced by a link or something that is not a file.")
        elif entry["sha256"] != files[name]["sha256"]:
            changes.append(f"{name} was changed after sealing.")
    if code and not same_code(code, result.code):
        changes.append("The seal code is not the one you wrote down. This is a different seal.")
    if changes:
        result.state = BROKEN
        result.problems += changes
    return result


def _public_key(key, keys):
    """The key we trust, or None. It never comes from the evidence."""
    path = Path(key) if key else Path(keys or keys_folder()) / (KEY + ".pub")
    if not key and not path.is_file():
        return None
    try:
        found = PUBLIC_KEY.fullmatch(path.read_text(encoding="utf-8").strip())
    except (OSError, UnicodeDecodeError) as error:
        raise SealError(f"Could not read the public key {path}: {error}") from error
    if not found:
        raise SealError(f"{path} is not a droidcheck public key ({KEY}.pub).")
    return found[1]


def _signer(text, signature, public_key):
    with tempfile.TemporaryDirectory() as temp:
        signature_file, trusted = Path(temp) / "signature", Path(temp) / "trusted"
        signature_file.write_bytes(signature)
        shared = ["-n", NAMESPACE, "-s", signature_file]
        if public_key:
            trusted.write_text(f"sealer {public_key}\n")
            command = ["-Y", "verify", "-f", trusted, "-I", "sealer", *shared]
            if ssh_keygen(command, text).returncode == 0:
                return GOOD
        # does it at least match the key it was made with?
        if ssh_keygen(["-Y", "check-novalidate", *shared], text).returncode == 0:
            return UNKNOWN
        return BROKEN
