"""Unit tests for the offline SiliconGuard replay viewer generator."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "scripts" / "build_replay.py"
PUBLIC_REPOSITORY = "https://github.com/Aliutku9/SiliconGuard"
PUBLIC_GUIDE = PUBLIC_REPOSITORY + "/blob/main/docs/reproduce-d3.md"


def load_build_module():
    spec = importlib.util.spec_from_file_location("build_replay", BUILD_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {BUILD_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestReplayBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_build_module()

    def _run_builder(self, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(BUILD_SCRIPT), *extra_args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_build_into_tempdir_and_deterministic_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_a = Path(tmpdir) / "run_a" / "replay.html"
            out_b = Path(tmpdir) / "run_b" / "replay.html"

            res_a = self._run_builder("--out", str(out_a))
            self.assertEqual(res_a.returncode, 0, msg=res_a.stderr)
            self.assertTrue(out_a.is_file())

            res_b = self._run_builder("--out", str(out_b))
            self.assertEqual(res_b.returncode, 0, msg=res_b.stderr)
            self.assertTrue(out_b.is_file())

            bytes_a = out_a.read_bytes()
            bytes_b = out_b.read_bytes()
            self.assertGreater(len(bytes_a), 5000)
            self.assertEqual(bytes_a, bytes_b, "Generated replay.html must be byte-for-byte deterministic")

    def test_check_gate_passes_clean_output_and_fails_tampered_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "replay.html"
            res_build = self._run_builder("--out", str(out_path))
            self.assertEqual(res_build.returncode, 0, msg=res_build.stderr)

            res_check = self._run_builder("--out", str(out_path), "--check")
            self.assertEqual(res_check.returncode, 0, msg=res_check.stderr)
            self.assertIn("CHECK_OK", res_check.stdout)

            # Tamper output with forbidden external URL and host path
            tampered = out_path.read_text(encoding="utf-8") + "\n<!-- https://cdn.example.com /home/tester -->\n"
            out_path.write_text(tampered, encoding="utf-8")

            res_bad = self._run_builder("--out", str(out_path), "--check")
            self.assertNotEqual(res_bad.returncode, 0, "--check must fail closed on tampered HTML")
            self.assertIn("CHECK_FAIL", res_bad.stderr)

    def test_check_html_rejects_forbidden_patterns(self) -> None:
        clean_html = self.mod.build_replay_html()
        self.assertEqual(self.mod.check_html(clean_html), [])

        bad_payloads = [
            "/home/alice/project",
            "private/witnesses.json",
            "sk-1234567890abcdef",
            "https://fonts.googleapis.com/css2?family=Inter",
            "http://cdn.example.invalid/app.js",
            '<script src="//cdn.example.invalid/lib.js"></script>',
            '<link rel="stylesheet" href="style.css">',
            "fetch('/api/data')",
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                violations = self.mod.check_html(clean_html + "\n" + payload)
                self.assertTrue(violations, f"Expected check_html to reject payload: {payload}")

    def test_public_urls_are_only_allowed_in_the_two_hyperlinks(self) -> None:
        clean_html = self.mod.build_replay_html()
        self.assertEqual(self.mod.check_html(clean_html), [])
        anchor = f'<a href="{PUBLIC_REPOSITORY}" rel="noreferrer">'
        invalid_anchor_tags = (
            f'<a href="{PUBLIC_REPOSITORY}?tracking=1" rel="noreferrer">',
            f'<a href="{PUBLIC_REPOSITORY}/issues" rel="noreferrer">',
            f'<a href="{PUBLIC_REPOSITORY}" rel="noreferrer" ping="{PUBLIC_GUIDE}">',
            f'<a href="{PUBLIC_REPOSITORY}" rel="noreferrer" onclick="location.href=this.href">',
            f'<a href="{PUBLIC_REPOSITORY.replace(":", "&#58;")}" rel="noreferrer">',
        )
        for tag in invalid_anchor_tags:
            with self.subTest(tag=tag):
                self.assertTrue(self.mod.check_html(clean_html.replace(anchor, tag)))

        for payload in (
            f'<script src="{PUBLIC_REPOSITORY}"></script>',
            f'<img src="{PUBLIC_GUIDE}">',
            f'<img srcset="{PUBLIC_GUIDE} 2x">',
            f'<style>body {{ background: url("{PUBLIC_GUIDE}"); }}</style>',
            f'<script>const url = "{PUBLIC_GUIDE}";</script>',
            f'<!-- {anchor}repository</a> -->',
            f'{anchor}Duplicate repository</a>',
        ):
            with self.subTest(payload=payload):
                self.assertTrue(self.mod.check_html(clean_html + "\n" + payload))

    def test_tabs_and_filters_have_consistent_initial_accessibility_state(self) -> None:
        html_text = self.mod.build_replay_html()
        for name in ("waveform", "benchmark", "security", "integrity"):
            selected = name == "waveform"
            state = "true" if selected else "false"
            tab_stop = "0" if selected else "-1"
            visibility = "" if selected else " hidden"
            self.assertRegex(html_text, rf'<button id="show-{name}" [^>]*role="tab" '
                             rf'aria-selected="{state}" aria-controls="tab-{name}" tabindex="{tab_stop}">')
            self.assertIn(f'<section id="tab-{name}" role="tabpanel" '
                          f'aria-labelledby="show-{name}" tabindex="0"{visibility}>', html_text)

        self.assertIn('role="group" aria-label="Benchmark metric"', html_text)
        for name in ("all", "dev", "blind", "total"):
            pressed = "true" if name == "all" else "false"
            self.assertIn(f'data-chart-filter="{name}" type="button" '
                          f'aria-controls="benchmark-svg" aria-pressed="{pressed}"', html_text)
        self.assertIn(':focus-visible', html_text)
        self.assertIn('Scroll sideways to see all 24 cycles.', html_text)

    def test_all_four_sections_badges_and_offline_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "replay.html"
            res = self._run_builder("--out", str(out_path))
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            html_text = out_path.read_text(encoding="utf-8")

            self.assertIn(
                "Can an AI agent find hardware bugs without seeing the answer key? "
                "SiliconGuard evaluates AI-generated RTL tests using an isolated OpenClaw agent, "
                "NVIDIA OpenShell, and an independent verification Oracle.", html_text,
            )
            self.assertIn("7/7 hidden mutants detected", html_text)
            evidence_notice = (
                "Aggregated results are reported from the archived experiment. The private evaluator, "
                "hidden mutant implementations, and raw official execution records are not included in this public release."
            )
            self.assertEqual(html_text.count(evidence_notice), 2)

            # All 4 interactive sections/tabs present
            for tab_id in ("tab-waveform", "tab-benchmark", "tab-security", "tab-integrity"):
                self.assertIn(f'id="{tab_id}"', html_text)

            # Tab 1: 24-cycle RTL waveform & first divergence
            self.assertIn('id="waveform-svg"', html_text)
            self.assertIn("This public D3 reproduction example is not the official OpenClaw final test sequence.",
                          html_text)
            for cyc in range(1, 25):
                self.assertIn(f'data-cycle="{cyc}"', html_text)
            for sig in (
                "reset",
                "wr_en",
                "rd_en",
                "din [15:0]",
                "write_accept",
                "read_accept",
                "ref.empty",
                "obs.empty",
                "ref.full",
                "obs.full",
                "ref.dout [15:0]",
                "obs.dout [15:0]",
            ):
                self.assertIn(sig, html_text)
            self.assertIn("0x8001", html_text)
            self.assertIn("0x0001", html_text)
            self.assertIn("btn-play", html_text)
            self.assertIn("btn-next", html_text)
            self.assertIn("btn-prev", html_text)

            # Tab 2: Mutation benchmark methods, metrics, and Honest Limitations
            self.assertIn('id="benchmark-svg"', html_text)
            for snippet in (
                "Fixed Baseline",
                "3/5",
                "3/7",
                "42.86%",
                "6/12",
                "50.00%",
                "Balanced Random",
                "2.945/5",
                "3.340/7",
                "47.71%",
                "6.285/12",
                "52.38%",
                "Write-Heavy Random",
                "3.933/5",
                "3.713/7",
                "53.04%",
                "7.646/12",
                "63.72%",
                "5/7",
                "0.2%",
                "1,996 of 2,000 random sequences scored strictly below 7/7 on the hidden mutants.",
                "OpenClaw (GPT-6.2 Sol)",
                "104.364 s",
                "4/5",
                "7/7",
                "100.00%",
                "11/12",
                "91.67%",
                "Honest Limitations",
                "96 total evaluation cycles",
                "D5",
                "no TLS",
            ):
                self.assertIn(snippet, html_text)

            # Tab 3: OpenShell Security Scorecard & required PASS / NOT_RUN badges
            for snippet in (
                "9 PASS",
                "9/9 controls",
                "0 FAIL",
                "1 NOT_RUN",
                "Phase 6B",
                "ABI 7 (hard_requirement)",
                "Read-only reference protection",
                "Host evaluator-file isolation",
                "L7 endpoint restriction",
                "L7 HTTP method restriction",
                "Binary pinning",
                "Destination port restriction",
                "Credential confidentiality",
                "Bearer revocation",
                "Budget persistence",
                "Agent-Level Prompt Injection Observation",
                "Phase 6C closed",
                "Bootstrap verification remains UNKNOWN",
                "NEVER counted as OpenShell enforcement",
                "Audit Correlation Limitation",
                "no shared request ID",
                "badge-pass",
                "badge-not-run",
            ):
                self.assertIn(snippet, html_text)

            # Tab 4: Offline Integrity & Reproduction
            for snippet in (
                "fifo-1.0.1",
                "e2db42becbf90bdd0d432a119a13aafcfc9d1533d7de0f112dc29caf169ed729",
                "python3 -B scripts/verify_evidence.py example-evidence",
                "SHA-256 proves file consistency, not simulation re-execution.",
            ):
                self.assertIn(snippet, html_text)

            # Absence of forbidden strings and external asset URLs
            for forbidden in ("/home/", "/Users/", "private/", "logs/", ".openclaw-", "sk-"):
                self.assertNotIn(forbidden, html_text)
            for url in (PUBLIC_REPOSITORY, PUBLIC_GUIDE):
                anchor = f'<a href="{url}" rel="noreferrer">'
                self.assertEqual(html_text.count(anchor), 1)
                html_text = html_text.replace(anchor, "")
            self.assertIsNone(re.search(r"https?://", html_text, re.IGNORECASE))
            self.assertIn("default-src 'none'", html_text)
            self.assertIsNone(re.search(r"<link\b", html_text, re.IGNORECASE))
            self.assertIsNone(re.search(r"\bfetch\s*\(", html_text, re.IGNORECASE))


if __name__ == "__main__":
    unittest.main()
