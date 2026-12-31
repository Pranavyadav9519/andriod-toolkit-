import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from droidcheck import evidence, redteam, seal


class Seal(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        patch = mock.patch.dict(os.environ, DROIDCHECK_KEYS=str(self.dir / "keys"))
        patch.start()
        self.addCleanup(patch.stop)
        seal.make_key(passphrase="")
        self.phone = self.dir / "phone"
        (self.phone / "sub").mkdir(parents=True)
        (self.phone / "packages.txt").write_text("apps")
        (self.phone / "sub" / "more.txt").write_text("more")

    def test_every_attack_ends_as_documented(self):
        self.assertEqual(redteam.attack(redteam.nothing), (redteam.MISSED,) * 2)
        for name, action, *expected in redteam.ATTACKS:
            with self.subTest(name):
                self.assertEqual(list(redteam.attack(action)), expected)

    def test_files_in_subfolders_are_sealed(self):
        seal.seal(self.phone)
        self.assertEqual(seal.check(self.phone).state, seal.GOOD)
        (self.phone / "sub" / "more.txt").write_text("less")
        self.assertIn("sub/more.txt was changed after sealing.", seal.check(self.phone).problems)

    def test_linked_folder_is_noticed(self):
        seal.seal(self.phone)
        (self.phone / "extra").symlink_to(self.dir)
        self.assertEqual(seal.check(self.phone).state, seal.BROKEN)

    def test_sealing_twice_is_refused(self):
        seal.seal(self.phone)
        (self.phone / "packages.txt").write_text("other")
        with self.assertRaisesRegex(seal.SealError, "already sealed"):
            seal.seal(self.phone)

    def test_links_are_not_sealed(self):
        (self.phone / "link").symlink_to("packages.txt")
        with self.assertRaisesRegex(seal.SealError, "link"):
            seal.seal(self.phone)

    def test_one_file_can_be_sealed_and_renamed(self):
        file = self.dir / "bugreport.zip"
        file.write_bytes(b"data")
        seal.seal(file)
        moved = file.rename(self.dir / "case17.zip")
        (self.dir / "bugreport.zip.seal").rename(self.dir / "case17.zip.seal")
        self.assertEqual(seal.check(moved).state, seal.GOOD)
        moved.write_bytes(b"date")
        self.assertEqual(seal.check(moved).state, seal.BROKEN)

    def test_someone_else_checks_with_the_public_key(self):
        seal.seal(self.phone)
        other = self.dir / "other-computer"
        self.assertEqual(seal.check(self.phone, keys=other).state, seal.UNKNOWN)
        public = self.dir / "keys" / "seal_key.pub"
        self.assertEqual(seal.check(self.phone, public, keys=other).state, seal.GOOD)
        public.write_text("cert-authority " + public.read_text())
        with self.assertRaises(seal.SealError):
            seal.check(self.phone, public, keys=other)

    def test_signature_for_another_purpose_is_refused(self):
        seal.seal(self.phone)
        path = self.phone / seal.SEAL
        text = path.read_bytes().partition(seal.SIGNATURE)[0]
        key = self.dir / "keys" / seal.KEY
        signature = seal.ssh_keygen(["-Y", "sign", "-f", key, "-n", "git"], text).stdout
        path.write_bytes(text + signature)
        self.assertEqual(seal.check(self.phone).state, seal.BROKEN)

    def test_damaged_seals_are_refused(self):
        seal.seal(self.phone)
        path = self.phone / seal.SEAL
        whole = path.read_bytes()
        for bad in (b"", b"[]", b'{"format":1,"files":{"a":1}}', whole[:-90], b" " + whole):
            with self.subTest(bad[:20]):
                path.write_bytes(bad)
                self.assertEqual(seal.check(self.phone).state, seal.BROKEN)

    def test_missing_ssh_keygen_is_explained(self):
        seal.seal(self.phone)
        with mock.patch.object(seal.subprocess, "run", side_effect=FileNotFoundError):
            self.assertIn("openssh-client", evidence.check_seal(self.phone).problems[0])

    def test_red_team_table(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(redteam.run(), 0)
        self.assertNotIn("Something is wrong", out.getvalue())


if __name__ == "__main__":
    unittest.main()
