import hashlib
import io
import unittest

from droidcheck.apk import ApkError, certificate_sha1s

from . import apps


class Certificates(unittest.TestCase):
    def test_every_signature_kind(self):
        cert = apps.certificate("maker")
        expected = [hashlib.sha1(cert).hexdigest()]
        files = {
            "v1": apps.app_v1(cert),
            "v2": apps.app_v2(cert),
            "v3": apps.app_v2(cert, scheme=0xF05368C0),
        }
        for kind, data in files.items():
            with self.subTest(kind=kind):
                self.assertEqual(certificate_sha1s(io.BytesIO(data)), expected)

    def test_unsigned_and_broken_files_are_errors(self):
        good = apps.app_v2(apps.certificate("maker"))
        with self.assertRaises(ApkError):
            certificate_sha1s(io.BytesIO(apps.unsigned_app()))
        with self.assertRaises(ApkError):
            certificate_sha1s(io.BytesIO(b"not a zip"))
        # Damage each byte of the signing block. It may misread, but must never crash.
        start, end = good.index(b"padding") - 20, good.index(b"APK Sig Block 42")
        for at in range(start, end):
            broken = good[:at] + b"\xff" + good[at + 1 :]
            try:
                certificate_sha1s(io.BytesIO(broken))
            except ApkError:
                pass


if __name__ == "__main__":
    unittest.main()
