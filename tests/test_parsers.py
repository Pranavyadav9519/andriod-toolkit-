import unittest

from droidcheck.parsers.packages import is_cut_off, parse_names, parse_packages
from droidcheck.parsers.special_access import (
    parse_accessibility,
    parse_device_admins,
    parse_notification_listeners,
)

from . import samples


class Packages(unittest.TestCase):
    def setUp(self):
        self.apps = parse_packages(samples.PACKAGES)

    def test_every_app_is_read_once(self):
        self.assertEqual(len(self.apps), 5)

    def test_only_granted_permissions_count(self):
        granted = self.apps["com.example.notes"].granted
        self.assertIn("android.permission.CAMERA", granted)
        self.assertNotIn("android.permission.READ_SMS", granted)

    def test_hidden_system_copy_does_not_replace_the_app_in_use(self):
        notes = self.apps["com.example.notes"]
        self.assertFalse(notes.system)
        self.assertEqual(notes.installer, "com.android.vending")
        self.assertEqual(notes.first_installed, "2026-01-02 10:00:00")

    def test_permissions_of_a_shared_user_are_found(self):
        app = self.apps["com.example.halfhidden"]
        self.assertIn("android.permission.RECORD_AUDIO", app.granted)
        self.assertIsNone(app.installer)

    def test_installed_for_any_user_counts(self):
        self.assertTrue(self.apps["com.mxspy"].installed)

    def test_removed_app(self):
        text = "Packages:\n  Package [a.b] (1):\n    User 0: installed=false\n"
        self.assertFalse(parse_packages(text)["a.b"].installed)

    def test_cut_off_list_is_noticed(self):
        text = samples.PACKAGES
        timeout = "\n*** SERVICE 'package' DUMP TIMEOUT (10000ms) EXPIRED ***\n"
        self.assertFalse(is_cut_off(text))
        self.assertFalse(is_cut_off(text + "\nPackage Changes:\n  Sequence" + timeout))
        self.assertTrue(is_cut_off(text + timeout))
        self.assertTrue(is_cut_off(text[: text.index("Shared users:")] + timeout))

    def test_names(self):
        self.assertEqual(parse_names("package:a.b\r\npackage:c.d_e\n"), {"a.b", "c.d_e"})

    def test_junk_gives_no_apps(self):
        self.assertEqual(parse_packages("error: closed\n"), {})


class SpecialAccess(unittest.TestCase):
    def test_accessibility_new_layout(self):
        self.assertEqual(
            parse_accessibility(samples.ACCESSIBILITY),
            {"com.example.syncservice", "com.example.notes"},
        )

    def test_accessibility_old_layout(self):
        self.assertEqual(
            parse_accessibility(samples.ACCESSIBILITY_OLD), {"com.example.syncservice"}
        )

    def test_device_admins(self):
        self.assertEqual(parse_device_admins(samples.DEVICE_POLICY), {"com.example.syncservice"})

    def test_notification_listeners(self):
        self.assertEqual(
            parse_notification_listeners(samples.LISTENER_SETTING),
            {"com.example.syncservice", "com.example.watch"},
        )
        self.assertEqual(
            parse_notification_listeners(samples.LISTENER_SECTION), {"com.example.syncservice"}
        )
        self.assertEqual(parse_notification_listeners("null\n"), set())

    def test_unknown_layout_is_not_reported_as_none_found(self):
        self.assertIsNone(parse_accessibility("Can't find service"))
        self.assertIsNone(parse_device_admins("Can't find service"))
        self.assertIsNone(parse_notification_listeners("Can't find service"))


if __name__ == "__main__":
    unittest.main()
