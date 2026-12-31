import contextlib
import io
import unittest
from unittest import mock

from droidcheck import pair
from droidcheck.cli import main

PHONE = "192.168.1.20"


class FakeNetwork:
    """Stands in for qrencode, avahi-browse and adb, and remembers what was asked."""

    def __init__(self, scans=True, right_password=True):
        self.scans, self.right_password = scans, right_password
        self.qr_text = None
        self.adb = []

    def run_tool(self, program, arguments, stdin="", package=None):
        if program == "qrencode":
            self.qr_text = stdin
            return b"[qr]"
        self.assert_browse(program)
        lines = ["+;eth0;IPv4;other;_x._tcp;local"]
        if arguments[-1] == pair.PAIRING:
            lines.append(self.line("SomeoneElse", "192.168.1.99", "1111"))
            if self.qr_text and self.scans:
                name = self.qr_text.split(";")[1].removeprefix("S:")
                lines.append(f"=;eth0;IPv6;{name};t;local;h.local;fe80::1;2222;")
                lines.append(self.line(name, PHONE, "2222"))
        else:
            lines.append(self.line("adb-other", "192.168.1.99", "3333"))
            lines.append(self.line("adb-mine", PHONE, "4444"))
        return "\n".join(lines).encode()

    @staticmethod
    def assert_browse(program):
        assert program == "avahi-browse", program

    @staticmethod
    def line(name, ip, port):
        return f'=;eth0;IPv4;{name};t;local;h.local;{ip};{port};"v=1"'

    def run_adb(self, arguments, stdin=""):
        self.adb.append((arguments, stdin))
        if arguments[0] == "pair":
            return b"Successfully paired to x" if self.right_password else b"Failed: Wrong password"
        return f"connected to {arguments[1]}\n".encode()


class Pairing(unittest.TestCase):
    def run_pair(self, network, *args, answers=("yes",), missing=(), own_address="192.168.1.5"):
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(pair, "run_tool", network.run_tool),
            mock.patch.object(pair, "run_adb", network.run_adb),
            mock.patch.object(pair.shutil, "which", lambda tool: tool not in missing),
            mock.patch.object(pair, "own_address", lambda: own_address),
            mock.patch.object(pair, "WAIT", 0.05),
            mock.patch.object(pair, "PAUSE", 0.01),
            mock.patch("builtins.input", side_effect=answers),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = main(["pair", *args])
        return code, out.getvalue(), err.getvalue()

    def test_qr_pairs_only_with_the_phone_that_scanned(self):
        network = FakeNetwork()
        code, out, _ = self.run_pair(network)
        self.assertEqual(code, 0)
        password = network.qr_text.split(";")[2].removeprefix("P:")
        self.assertRegex(network.qr_text, r"^WIFI:T:ADB;S:\w+;P:\w{12};;$")
        self.assertEqual(
            network.adb,
            [(["pair", f"{PHONE}:2222"], password + "\n"), (["connect", f"{PHONE}:4444"], "")],
        )
        self.assertIn(f"--serial {PHONE}:4444", out)
        self.assertNotIn(password, out)

    def test_each_qr_code_is_new(self):
        first, second = FakeNetwork(), FakeNetwork()
        self.run_pair(first)
        self.run_pair(second)
        self.assertNotEqual(first.qr_text, second.qr_text)

    def test_no_scan_means_no_connection(self):
        network = FakeNetwork(scans=False)
        code, _, err = self.run_pair(network)
        self.assertEqual((code, network.adb), (2, []))
        self.assertIn("Bridged Adapter", err)

    def test_everything_missing_is_listed_at_once(self):
        network = FakeNetwork()
        code, _, err = self.run_pair(network, missing=("qrencode", "avahi-browse"), own_address="10.0.2.15")
        self.assertEqual((code, network.qr_text), (2, None))
        self.assertIn("sudo apt install qrencode avahi-daemon avahi-utils", err)
        self.assertIn("Bridged Adapter", err)
        self.assertIn("pair --code", err)

    def test_discovery_service_off(self):
        network = FakeNetwork()
        network.assert_browse = mock.Mock(side_effect=pair.CollectError("Daemon not running"))
        code, _, err = self.run_pair(network)
        self.assertEqual((code, network.qr_text), (2, None))
        self.assertIn("sudo systemctl start avahi-daemon", err)

    def test_code_way_works_without_the_qr_programs(self):
        answers = ("yes", f"{PHONE}:2222", "123456", f"{PHONE}:4444")
        code, _, _ = self.run_pair(
            FakeNetwork(),
            "--code",
            answers=answers,
            missing=("qrencode", "avahi-browse"),
            own_address="10.0.2.15",
        )
        self.assertEqual(code, 0)

    def test_refused_pairing_stops(self):
        network = FakeNetwork(right_password=False)
        self.assertEqual(self.run_pair(network)[0], 2)
        self.assertEqual(len(network.adb), 1)

    def test_no_consent(self):
        network = FakeNetwork()
        self.assertEqual(self.run_pair(network, answers=("no",))[0], 1)
        self.assertIsNone(network.qr_text)

    def test_pairing_code(self):
        network = FakeNetwork()
        answers = ("yes", f"{PHONE}:2222", "123456", f"{PHONE}:4444")
        self.assertEqual(self.run_pair(network, "--code", answers=answers)[0], 0)
        self.assertEqual(network.adb[0], (["pair", f"{PHONE}:2222"], "123456\n"))
        self.assertEqual(network.adb[1][0], ["connect", f"{PHONE}:4444"])

    def test_typing_mistakes_are_caught(self):
        for answers in (("yes", "phone"), ("yes", f"{PHONE}:2222", "12")):
            network = FakeNetwork()
            self.assertEqual(self.run_pair(network, "--code", answers=answers)[0], 2)
            self.assertEqual(network.adb, [])


if __name__ == "__main__":
    unittest.main()
