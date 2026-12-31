"""Run the real commands. A small stand-in script plays the part of adb."""

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from droidcheck import iocs, seal
from droidcheck.cli import main

from . import apps, samples

FAKE_ADB = """#!{python}
import os, sys
from pathlib import Path
args = sys.argv[1:]
with open({log!r}, "a") as log:
    log.write(" ".join(args) + "\\n")
if args == ["devices"]:
    print("List of devices attached")
    for line in os.environ["FAKE_PHONES"].split(","):
        if line: print(line.replace("=", "\\t"))
    sys.exit()
command = " ".join(args[3:])
if args[2] == "exec-out":  # commands on the phone's files: run them on ours
    os.execvp("sh", ["sh", "-c", command])
if command == os.environ.get("FAKE_FAIL"):
    sys.exit("error: closed")
answers = Path({answers!r})
print((answers / command.replace(" ", "_")).read_text())
"""


class EndToEnd(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.log = self.dir / "adb.log"
        answers, tools = self.dir / "answers", self.dir / "bin"
        answers.mkdir()
        tools.mkdir()
        for command, text in {
            "getprop ro.product.model": "Test Phone",
            "getprop ro.build.version.release": "16",
            "getprop ro.build.version.security_patch": "2026-12-01",
            "dumpsys -t 120 package": self.packages(),
            "pm list packages": "package:com.example.notes\npackage:com.mxspy",
            "dumpsys -t 30 accessibility": samples.ACCESSIBILITY,
            "dumpsys -t 30 device_policy": samples.DEVICE_POLICY,
            "settings get secure enabled_notification_listeners": samples.LISTENER_SETTING,
        }.items():
            (answers / command.replace(" ", "_")).write_text(text)
        adb = tools / "adb"
        adb.write_text(
            FAKE_ADB.format(python=sys.executable, log=str(self.log), answers=str(answers))
        )
        adb.chmod(0o755)
        changes = {"PATH": f"{tools}:{os.environ['PATH']}", "FAKE_PHONES": "ABC=device"}
        changes["DROIDCHECK_KEYS"] = str(self.dir / "keys")
        patch = mock.patch.dict(os.environ, changes)
        patch.start()
        self.addCleanup(patch.stop)
        seal.make_key(passphrase="")

    def packages(self):
        """Give the sample phone real app files to read."""
        text = samples.PACKAGES
        for name, style in (("com.example.notes", "new"), ("com.example.syncservice", "old")):
            maker = apps.certificate(name)
            folder = self.dir / "data" / f"{name}-1=="
            folder.mkdir(parents=True)
            (folder / "base.apk").write_bytes(apps.app_v2(maker) if style == "new" else apps.app_v1(maker))
            path = folder if style == "new" else folder / "base.apk"
            head = f"  Package [{name}] (aaa"
            at = text.index("\n", text.index(head)) + 1
            text = text[:at] + f"    codePath={path}\n" + text[at:]
        return text

    def run_cli(self, *args, answer="yes"):
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch(
                "builtins.input",
                **({"return_value": answer} if isinstance(answer, str) else {"side_effect": answer}),
            ),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()

    def collect(self):
        folder = self.dir / "phone"
        self.assertEqual(self.run_cli("collect", folder)[0], 0)
        return folder

    def scan_json(self, target):
        file = self.dir / "result.json"
        code, text, err = self.run_cli("scan", target, "--json", file)
        self.assertEqual(code, 0, err)
        return json.loads(file.read_text()), text

    def check_expected_findings(self, data):
        found = {(f["package"], f["check"]): f["severity"] for f in data["findings"]}
        self.assertEqual(found[("com.mxspy", "known-spyware")], "CRITICAL")
        self.assertEqual(found[("com.example.syncservice", "risky-access")], "HIGH")
        self.assertEqual(found[("com.example.halfhidden", "risky-access")], "HIGH")
        self.assertEqual(found[("com.example.notes", "risky-access")], "MEDIUM")
        self.assertEqual(data["device"]["model"], "Test Phone")

    def test_collect_then_scan(self):
        folder = self.collect()
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        data, text = self.scan_json(folder)
        self.check_expected_findings(data)
        # The two sample apps without a file on the phone are the only gap.
        self.assertEqual(len(data["not_checked"]), 1)
        self.assertIn("2 app(s)", data["not_checked"][0])
        self.assertLess(text.index("[CRITICAL]"), text.index("[HIGH]"))

    def test_app_fingerprints_match_the_files(self):
        saved = json.loads((self.collect() / "app_files.json").read_text())
        for name in ("com.example.notes", "com.example.syncservice"):
            file = self.dir / "data" / f"{name}-1==" / "base.apk"
            self.assertEqual(saved[name]["sha256"], hashlib.sha256(file.read_bytes()).hexdigest())
            maker = hashlib.sha1(apps.certificate(name)).hexdigest()
            self.assertEqual(saved[name]["certificates"], [maker])
        self.assertNotIn("com.android.phone", saved)

    def test_renamed_spyware_is_found_on_the_phone(self):
        maker = hashlib.sha1(apps.certificate("com.example.notes")).hexdigest()
        extra = self.dir / "extra.stix2"
        extra.write_text(json.dumps({"objects": [
            {"type": "indicator", "id": "1", "pattern": f"[app:cert.sha1='{maker.upper()}']"}
        ]}))
        folder = self.collect()
        text = self.run_cli("scan", folder, "--iocs", extra)[1]
        self.assertIn("signed with the same certificate", text)

    def test_bug_report(self):
        file = self.dir / "bugreport.zip"
        with zipfile.ZipFile(file, "w") as archive:
            archive.writestr("main_entry.txt", "bugreport-test.txt")
            archive.writestr("bugreport-test.txt", samples.bugreport())
        self.check_expected_findings(self.scan_json(file)[0])

    def test_nothing_is_read_without_consent(self):
        code, _, _ = self.run_cli("collect", self.dir / "phone", answer="no")
        self.assertEqual(code, 1)
        self.assertFalse(self.log.exists())
        self.assertFalse((self.dir / "phone").exists())

    def test_phone_problems_are_explained(self):
        for phones, message in (
            ("", "droidcheck pair"),
            ("ABC=unauthorized", "accept the USB debugging prompt"),
            ("ABC=device,DEF=device", "--serial"),
        ):
            with self.subTest(phones=phones), mock.patch.dict(os.environ, FAKE_PHONES=phones):
                code, _, err = self.run_cli("collect", self.dir / "phone")
                self.assertEqual(code, 2)
                self.assertIn(message, err)

    def test_existing_folder_is_left_alone(self):
        folder = self.collect()
        before = (folder / "packages.txt").read_bytes()
        self.assertEqual(self.run_cli("collect", folder)[0], 2)
        self.assertEqual((folder / "packages.txt").read_bytes(), before)

    def test_partial_collection(self):
        with mock.patch.dict(os.environ, FAKE_FAIL="dumpsys -t 30 device_policy"):
            folder = self.collect()
        data, text = self.scan_json(folder)
        self.assertIn("NOT CHECKED", text)
        self.assertTrue(any("device admin" in gap for gap in data["not_checked"]))

    def test_apps_missing_from_the_list_are_reported(self):
        folder = self.collect()
        (folder / "package_names.txt").write_text("package:com.example.notes\npackage:x.lost\n")
        data, _ = self.scan_json(folder)
        self.assertIn("1 installed app(s) are not in the app list", data["not_checked"][0])

    def test_failed_app_list_leaves_nothing_behind(self):
        with mock.patch.dict(os.environ, FAKE_FAIL="dumpsys -t 120 package"):
            self.assertEqual(self.run_cli("collect", self.dir / "phone")[0], 2)
        self.assertFalse((self.dir / "phone").exists())

    def test_scan_before_collect_explains_the_order(self):
        code, _, err = self.run_cli("scan", self.dir / "my-phone")
        self.assertEqual(code, 2)
        self.assertLess(err.index("droidcheck pair"), err.index("droidcheck collect"))
        self.assertLess(err.index("droidcheck collect"), err.index("droidcheck scan"))

    def test_guide_demo_words_and_wrong_keys(self):
        code, out, _ = self.run_cli(answer=["hello", "1", "", "4", "", "5"])
        self.assertEqual(code, 0)
        self.assertIn("Please type a number from 1 to 5", out)
        self.assertIn("TheTruthSpy", out)
        self.assertIn("stalkerware ", out)

    def test_guide_checks_a_phone_by_cable(self):
        with contextlib.chdir(self.dir):
            code, out, _ = self.run_cli(answer=["2", "3", "yes", "", "", "5"])
            reports = list(self.dir.glob("report-my-phone-*.txt"))
        self.assertEqual((code, len(reports)), (0, 1))
        self.assertIn("TheTruthSpy", reports[0].read_text())
        self.assertIn("python3 -m droidcheck collect my-phone-", out)

    def test_guide_goes_on_after_an_error(self):
        code, out, _ = self.run_cli(answer=["2", "4", "nothing.zip", "", "5"])
        self.assertEqual(code, 0)
        self.assertIn("That did not work", out)

    def test_changed_evidence_is_noticed(self):
        folder = self.collect()
        with (folder / "packages.txt").open("a") as file:
            file.write("\n")
        self.assertIn("packages.txt was changed", self.scan_json(folder)[1])

    def test_collected_evidence_is_sealed(self):
        folder = self.dir / "phone"
        out = self.run_cli("collect", folder, "--by", "Asha", "--case", "17")[1]
        code = seal.check(folder).code
        self.assertIn(code, out)
        self.assertIn("Seal: good", self.scan_json(folder)[1])
        self.assertIn("by Asha, case 17", self.scan_json(folder)[1])
        spoken = code.replace("-", " ").lower()
        self.assertEqual(self.run_cli("verify", folder, "--code", spoken)[0], 0)
        self.assertEqual(self.run_cli("verify", folder, "--code", "AAAA")[0], 1)

    def test_deleted_evidence_is_noticed(self):
        folder = self.collect()
        (folder / "accessibility.txt").unlink()
        data, text = self.scan_json(folder)
        self.assertIn("accessibility.txt was deleted after sealing.", data["warnings"])
        self.assertIn("Seal: NOT TRUSTED", text)

    def test_evidence_is_kept_if_sealing_fails(self):
        with mock.patch.object(seal, "ssh_keygen", side_effect=seal.SealError("not installed")):
            code, out, _ = self.run_cli("collect", self.dir / "phone")
        self.assertEqual(code, 0)
        self.assertIn("NOT SEALED", out)
        self.assertIn("Seal: none", self.scan_json(self.dir / "phone")[1])

    def test_unreadable_evidence_is_never_called_clean(self):
        folder = self.collect()
        (folder / "packages.txt").write_text("error: closed")
        code, out, err = self.run_cli("scan", folder)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("nothing was checked", err)

    def test_terminal_control_codes_are_removed(self):
        folder = self.collect()
        evil = "Packages:\n  Package [a.\x1b[2Jb] (1):\n    installerPackageName=\x1b]0;x\x07\n"
        evil += "    x.CAMERA: granted=true\n    android.permission.CAMERA: granted=true\n"
        (folder / "packages.txt").write_text(evil)
        text = self.scan_json(folder)[1]
        self.assertIn("a.?", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)


if __name__ == "__main__":
    unittest.main()
