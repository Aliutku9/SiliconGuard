"""Unit tests for the SiliconGuard public release sanitization gate."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
CHECK_SCRIPT = REPO_ROOT / "scripts" / "check_public_release.py"


def load_checker_module():
    spec = importlib.util.spec_from_file_location("check_public_release", CHECK_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {CHECK_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestPublicReleaseCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_checker_module()

    def _run_checker(self, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(CHECK_SCRIPT), *extra_args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_real_allowlist_passes(self) -> None:
        res = self._run_checker()
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("RELEASE_CHECK_OK", res.stdout)

    def test_temp_files_with_forbidden_patterns_fail_closed(self) -> None:
        samples = [
            ("/home/" + "user/secrets.txt", "host_home_linux"),
            ("/Users/" + "dev/project", "host_home_macos"),
            ("private/" + "evidence/lock.json", "private_dir_ref"),
            ("token=" + "sk-" + "test1234567890", "api_key_prefix_sk"),
            ("auth=" + "oauth" + "_token", "oauth_marker"),
            ("id=" + "account-" + "9999", "account_id_prefix"),
            ("run=" + "sg5c-" + "demo", "run_id_sg5c"),
            ("run=" + "sg6c-" + "demo", "run_id_sg6c"),
            ("run=" + "sg5b-" + "demo", "run_id_sg5b"),
            ("contact=nobody" + "@gmail.com", "email_gmail"),
        ]
        for payload, expected_rule in samples:
            with self.subTest(rule=expected_rule):
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    (root / "README.md").write_text(payload + "\n", encoding="utf-8")
                    (root / ".gitignore").write_text(
                        "private/\nlogs/\n*.db\n*.sqlite\n*.vvp\n*.vcd\n.env\n",
                        encoding="utf-8",
                    )
                    violations = self.mod.check_release(
                        root, allowlist=("README.md", ".gitignore")
                    )
                    self.assertTrue(violations, f"Expected violation for rule {expected_rule}")
                    self.assertTrue(
                        any(expected_rule in v for v in violations),
                        f"Expected rule {expected_rule} in {violations}",
                    )
                    # Verify matched secret value itself is never leaked in violation output
                    if expected_rule == "api_key_prefix_sk":
                        self.assertFalse(any("test1234567890" in v for v in violations))

    def test_missing_gitignore_rule_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "README.md").write_text("Clean readme.\n", encoding="utf-8")
            (root / ".gitignore").write_text("private/\nlogs/\n", encoding="utf-8")
            violations = self.mod.check_release(root, allowlist=("README.md", ".gitignore"))
            self.assertTrue(any("missing_ignore_rule(*.db)" in v for v in violations))
            self.assertTrue(any("missing_ignore_rule(*.sqlite)" in v for v in violations))
            self.assertTrue(any("missing_ignore_rule(*.vvp)" in v for v in violations))
            self.assertTrue(any("missing_ignore_rule(*.vcd)" in v for v in violations))
            self.assertTrue(any("missing_ignore_rule(.env)" in v for v in violations))


if __name__ == "__main__":
    unittest.main()
