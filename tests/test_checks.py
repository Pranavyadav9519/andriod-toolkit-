import json
import tempfile
import unittest
from pathlib import Path

from droidcheck.findings import Severity
from droidcheck.iocs import BUNDLED, Indicator, IndicatorError, Indicators, load_indicators
from droidcheck.modules.known_spyware import check_known_spyware
from droidcheck.modules.risky_access import check_risky_access, rate
from droidcheck.parsers.app_files import AppFile
from droidcheck.parsers.packages import App
from droidcheck.scanner import Phone

P = "android.permission."
SPY = "com.example.spy"


def phone(*apps, **changes):
    values = {
        "apps": {a.name: a for a in apps},
        "accessibility": set(),
        "device_admins": set(),
        "notification_listeners": set(),
        "app_files": {a.name: AppFile("0" * 64, ["1" * 40]) for a in apps},
        "indicators": Indicators({SPY: Indicator("ExampleSpy", False, "test")}),
    }
    return Phone(**(values | changes))


class KnownSpyware(unittest.TestCase):
    def severity(self, app, watchware=False):
        indicators = Indicators({SPY: Indicator("ExampleSpy", watchware, "test")})
        findings = check_known_spyware(phone(app, indicators=indicators)).findings
        return findings[0].severity if findings else None

    def test_severity_depends_on_the_situation(self):
        self.assertEqual(self.severity(App(SPY)), Severity.CRITICAL)
        self.assertEqual(self.severity(App(SPY), watchware=True), Severity.HIGH)
        self.assertEqual(self.severity(App(SPY, system=True)), Severity.HIGH)
        self.assertEqual(self.severity(App(SPY, installed=False)), Severity.MEDIUM)

    def test_similar_name_is_not_a_match(self):
        self.assertIsNone(self.severity(App(SPY + ".notes")))


    def test_renamed_spyware_is_caught_by_maker_or_file(self):
        spy = Indicator("ExampleSpy", False, "test")
        known = Indicators(certificates={"c" * 40: spy}, files={"f" * 64: spy})
        for file in (AppFile("0" * 64, ["C".lower() * 40]), AppFile("f" * 64, [])):
            with self.subTest(file=file):
                result = check_known_spyware(
                    phone(App("harmless.name"), indicators=known, app_files={"harmless.name": file})
                )
                self.assertEqual(result.findings[0].severity, Severity.CRITICAL)
                self.assertEqual(result.not_checked, [])

    def test_unread_app_files_are_reported(self):
        file = AppFile(None, [], "no access")
        for files in (None, {}, {"a.b": file}):
            with self.subTest(files=files):
                result = check_known_spyware(phone(App("a.b"), app_files=files))
                self.assertEqual(len(result.not_checked), 1)


class RiskyAccess(unittest.TestCase):
    def test_rating(self):
        # from_store, kinds of private data, accessibility, admin, notifications
        cases = [
            ((False, 0, True, False, False), Severity.HIGH),
            ((False, 3, False, False, False), Severity.HIGH),
            ((False, 0, False, True, False), Severity.MEDIUM),
            ((False, 0, False, False, True), Severity.MEDIUM),
            ((False, 1, False, False, False), Severity.LOW),
            ((False, 0, False, False, False), None),
            ((True, 6, True, True, True), Severity.MEDIUM),
            ((True, 5, False, False, False), Severity.LOW),
            ((True, 4, False, False, False), None),
        ]
        for facts, expected in cases:
            with self.subTest(facts=facts):
                self.assertEqual(rate(*facts), expected)

    def test_system_and_removed_apps_are_skipped(self):
        grants = {P + "READ_SMS", P + "CAMERA", P + "RECORD_AUDIO"}
        apps = [App("a.b", system=True, granted=grants), App("c.d", installed=False, granted=grants)]
        self.assertEqual(check_risky_access(phone(*apps)).findings, [])

    def test_missing_evidence_is_reported(self):
        result = check_risky_access(phone(App("a.b"), accessibility=None))
        self.assertEqual(len(result.not_checked), 1)
        self.assertIn("accessibility", result.not_checked[0])

    def test_access_held_by_an_unlisted_app_is_reported(self):
        findings = check_risky_access(phone(App("a.b"), device_admins={"x.ghost"})).findings
        self.assertEqual([f.package for f in findings], ["x.ghost"])


class IndicatorFiles(unittest.TestCase):
    def test_bundled_list(self):
        everything = load_indicators(BUNDLED)
        self.assertGreater(len(everything.certificates), 400)
        self.assertGreater(len(everything.files), 3000)
        self.assertEqual({len(value) for value in everything.certificates}, {40})
        self.assertEqual({len(value) for value in everything.files}, {64})
        found = everything.names
        self.assertGreater(len(found), 500)
        self.assertEqual(found["com.mxspy"].family, "TheTruthSpy")
        self.assertFalse(found["com.mxspy"].watchware)
        self.assertTrue(found["com.wondershare.famisafe"].watchware)

    def test_other_indicator_kinds_are_counted(self):
        bundle = {
            "objects": [
                {"type": "indicator", "id": "1", "pattern": "[app:id = 'a.b']"},
                {"type": "indicator", "id": "2", "pattern": "[domain-name:value='x.test']"},
                {"type": "indicator", "id": "3", "pattern": "[app:id='a' AND app:id='b']"},
            ]
        }
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder, "list.stix2")
            file.write_text(json.dumps(bundle))
            found = load_indicators(file)
            self.assertEqual((list(found.names), found.unused), (["a.b"], 2))
            file.write_text("[]")
            with self.assertRaises(IndicatorError):
                load_indicators(file)


if __name__ == "__main__":
    unittest.main()
