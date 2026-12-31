"""Attack our own seal on copies of the demo phone, and show what gets past it."""

import json
import shutil
import tempfile
from pathlib import Path

from . import seal
from .evidence import MANIFEST, sha256

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo-phone"
TARGET = "packages.txt"


class Lab:
    """One sealed copy of the demo phone, with a key of its own."""

    def __init__(self, folder):
        self.keys, self.attacker_keys = folder / "keys", folder / "attacker"
        for keys in (self.keys, self.attacker_keys):
            seal.make_key(keys, passphrase="")
        self.phone = self.new_phone(folder / "phone")
        self.other = self.new_phone(folder / "other-phone")
        self.hide_spyware(self.other)
        self.code = self.seal(self.phone)
        self.seal(self.other)

    def new_phone(self, folder):
        shutil.copytree(DEMO, folder)
        hashes = {file.name: sha256(file.read_bytes()) for file in folder.iterdir()}
        (folder / MANIFEST).write_text(json.dumps({"sha256": hashes}))
        return folder

    def seal(self, folder, keys=None):
        return seal.seal(folder, by="demo", keys=keys or self.keys)

    def hide_spyware(self, folder=None):
        """Edit the app list, and fix its fingerprint in the manifest too."""
        folder = folder or self.phone
        file, manifest = folder / TARGET, folder / MANIFEST
        old = file.read_bytes()
        file.write_bytes(old.replace(b"com.mxspy", b"com.notes"))
        manifest.write_text(manifest.read_text().replace(sha256(old), sha256(file.read_bytes())))


def nothing(lab):
    pass


def edit(lab):
    lab.hide_spyware()


def edit_and_fix_seal(lab):
    path = lab.phone / seal.SEAL
    lab.hide_spyware()
    text = path.read_text()
    old = json.loads(text.partition(seal.SIGNATURE.decode())[0])["files"]
    for name, entry in seal.list_files(lab.phone).items():
        text = text.replace(old[name]["sha256"], entry["sha256"])
    path.write_text(text)


def delete(lab):
    (lab.phone / "accessibility.txt").unlink()


def add(lab):
    (lab.phone / "app_files.json").write_text("{}")


def link(lab):
    file, copy = lab.phone / TARGET, lab.phone.parent / "copy.txt"
    file.rename(copy)
    file.symlink_to(copy)


def remove_seal(lab):
    lab.hide_spyware()
    (lab.phone / seal.SEAL).unlink()


def own_key(lab):
    remove_seal(lab)
    lab.seal(lab.phone, lab.attacker_keys)


def swap(lab):
    shutil.rmtree(lab.phone)
    lab.other.rename(lab.phone)


def stolen_key(lab):
    remove_seal(lab)
    lab.seal(lab.phone)


def before_sealing(lab):
    remove_seal(lab)
    lab.code = lab.seal(lab.phone)  # the code on paper is for the edited copy


CAUGHT, MISSED = "caught", "MISSED"

# what we expect: without the code on paper, with it
ATTACKS = [
    ("Hide spyware by editing the app list", edit, CAUGHT, CAUGHT),
    ("Edit it and fix the fingerprints in the seal", edit_and_fix_seal, CAUGHT, CAUGHT),
    ("Delete a file", delete, CAUGHT, CAUGHT),
    ("Add a fake file", add, CAUGHT, CAUGHT),
    ("Swap a file for a link", link, CAUGHT, CAUGHT),
    ("Edit it and remove the seal", remove_seal, CAUGHT, CAUGHT),
    ("Edit it and seal it with another key", own_key, CAUGHT, CAUGHT),
    ("Swap in another folder you sealed", swap, MISSED, CAUGHT),
    ("Steal your key and passphrase, seal again", stolen_key, MISSED, CAUGHT),
    ("Change the evidence before it is sealed", before_sealing, MISSED, MISSED),
]


def attack(action):
    """Run one attack, return the result without and with the code."""
    with tempfile.TemporaryDirectory() as temp:
        lab = Lab(Path(temp))
        action(lab)
        checks = (
            seal.check(lab.phone, keys=lab.keys),
            seal.check(lab.phone, keys=lab.keys, code=lab.code),
        )
    return tuple(MISSED if check.state == seal.GOOD else CAUGHT for check in checks)


def run():
    print("Attacking copies of the demo phone. Nothing here touches your own evidence.\n")
    if attack(nothing) != (MISSED, MISSED):
        print("Untouched evidence was called changed, so these results mean nothing.")
        return 1
    print(f"{'Attack':<46}{'Seal':<9}Seal + code on paper")
    surprises = 0
    for name, action, *expected in ATTACKS:
        result = attack(action)
        surprises += list(result) != expected
        print(f"{name:<46}{result[0]:<9}{result[1]}", flush=True)
    print("\nMISSED is what a seal can't do:")
    print("- Without the code on paper, a stolen key or a swapped folder gets through.")
    print("- A seal can't know what happened before it was made. Seal straight away, with a witness.")
    if surprises:
        print(f"\n{surprises} result(s) differ from what we expect. Something is wrong with the seal.")
    return 1 if surprises else 0
