import json
import shutil
import tempfile
import unittest
from pathlib import Path
from scripts.verify_evidence import digest, verify


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)/"bundle"
        shutil.copytree("example-evidence", self.root)
        self.file = self.root/"replay_data.json"
        self.manifest = self.root/"manifest.json"

    def test_good(self):
        self.assertEqual(verify(self.root, digest(self.manifest.read_bytes())), "INTEGRITY_OK")
        self.assertEqual(verify(self.root, "a"*64), "MISMATCH")

    def test_byte(self):
        raw = bytearray(self.file.read_bytes())
        raw[1] ^= 1
        self.file.write_bytes(raw)
        self.assertEqual(verify(self.root), "MISMATCH")

    def test_missing(self):
        self.file.unlink()
        self.assertEqual(verify(self.root), "INCOMPLETE")

    def test_extra(self):
        (self.root/"extra").touch()
        self.assertEqual(verify(self.root), "MISMATCH")

    def test_symlink(self):
        self.file.unlink()
        self.file.symlink_to(self.manifest)
        self.assertEqual(verify(self.root), "MISMATCH")

    def test_names(self):
        raw = self.manifest.read_text()
        for name in ("../outside", "/absolute", "replay_data.json", "manifest.json"):
            self.manifest.write_text(raw.replace('"files": {','"files": {'+json.dumps(name)+':"fake",'))
            self.assertEqual(verify(self.root), "MISMATCH")

    def test_exit_codes(self):
        import subprocess
        import sys
        for state in ("INTEGRITY_OK", "MISMATCH", "INCOMPLETE"):
            if state == "MISMATCH":
                self.file.write_bytes(b"corrupt")
            if state == "INCOMPLETE":
                self.file.unlink()
            result = subprocess.run([sys.executable,"scripts/verify_evidence.py",str(self.root)],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.stdout.strip(), state)
            self.assertEqual(result.returncode, int(state != "INTEGRITY_OK"))
