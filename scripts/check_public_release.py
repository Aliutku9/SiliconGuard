#!/usr/bin/env python3
"""Fail-closed public release sanitization gate for SiliconGuard.

Checks an explicit allowlist of publication candidates for forbidden leaks
(without ever printing matched secret values) and verifies that .gitignore
contains required exclusion rules for host state and private artifacts.

Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent

ALLOWLIST: tuple[str, ...] = (
    "README.md",
    "LICENSE",
    ".gitignore",
    "docs/replay.html",
    "docs/reproduce-d3.md",
    "docs/fifo-contract.md",
    "docs/threat-model.md",
    "docs/openshell-feedback.md",
    "example-evidence/manifest.json",
    "example-evidence/replay_data.json",
    "scripts/__init__.py",
    "scripts/verify_evidence.py",
    "scripts/build_replay.py",
    "scripts/check_public_release.py",
    "tests/__init__.py",
    "tests/test_evidence.py",
    "tests/test_replay.py",
    "tests/test_public_release.py",
    "tests/test_public_demo.py",
    "rtl/fifo.v",
    "rtl/fifo_d3.v",
    "harness/fifo_tb.sv",
    "oracle/__init__.py",
    "oracle/core.py",
    "oracle/public_demo.py",
    "policies/public-offline.yaml",
    "examples/openclaw.json",
    "phase5/agent-workspace/contract.md",
    "phase5/agent-workspace/example.json",
    "phase5/agent-workspace/rationale.txt",
    "phase5/agent-workspace/schema.json",
)

# Forbidden leak rules: (rule_name, compiled_regex)
FORBIDDEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("host_home_linux", re.compile(r"/home/")),
    ("host_home_macos", re.compile(r"/Users/")),
    ("private_dir_ref", re.compile(r"private/")),
    ("api_key_prefix_sk", re.compile(r"sk-")),
    ("oauth_marker", re.compile(r"oauth", re.IGNORECASE)),
    ("account_id_prefix", re.compile(r"account-", re.IGNORECASE)),
    ("run_id_sg5c", re.compile(r"sg5c-", re.IGNORECASE)),
    ("run_id_sg6c", re.compile(r"sg6c-", re.IGNORECASE)),
    ("run_id_sg5b", re.compile(r"sg5b-", re.IGNORECASE)),
    ("email_gmail", re.compile(r"@gmail\.com", re.IGNORECASE)),
)

# Narrow exemptions for files that legitimately name rule tokens or ignore globs.
# Real values such as /home/<username>, sg5c-/sg6c-/sg5b-, account-, or @gmail.com
# remain strictly forbidden everywhere.
RULE_EXEMPTIONS: dict[str, frozenset[str]] = {
    ".gitignore": frozenset({"private_dir_ref", "oauth_marker"}),
    "scripts/build_replay.py": frozenset(
        {"host_home_linux", "host_home_macos", "private_dir_ref", "api_key_prefix_sk"}
    ),
    "tests/test_replay.py": frozenset(
        {"host_home_linux", "host_home_macos", "private_dir_ref", "api_key_prefix_sk"}
    ),
    "scripts/check_public_release.py": frozenset(
        {
            "host_home_linux",
            "host_home_macos",
            "private_dir_ref",
            "api_key_prefix_sk",
            "oauth_marker",
            "account_id_prefix",
            "run_id_sg5c",
            "run_id_sg6c",
            "run_id_sg5b",
            "email_gmail",
        }
    ),
    "tests/test_public_release.py": frozenset(
        {
            "host_home_linux",
            "host_home_macos",
            "private_dir_ref",
            "api_key_prefix_sk",
            "oauth_marker",
            "account_id_prefix",
            "run_id_sg5c",
            "run_id_sg6c",
            "run_id_sg5b",
            "email_gmail",
        }
    ),
}

# Required ignore rules in .gitignore: (label, accepted uncommented lines)
REQUIRED_GITIGNORE_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("private/", ("private/", "/private/")),
    ("logs/", ("logs/", "/logs/")),
    ("*.db", ("*.db", "*.db*")),
    ("*.sqlite", ("*.sqlite", "*.sqlite*")),
    ("*.vvp", ("*.vvp",)),
    ("*.vcd", ("*.vcd",)),
    (".env", (".env", ".env*")),
)

# Extra check to ensure exempted sanitizer/test files never leak real /home/<user> paths.
REAL_HOME_RE = re.compile(r"/home/[a-zA-Z0-9._-]+")
SAFE_HOME_PLACEHOLDERS = frozenset({"/home/alice", "/home/tester", "/home/user"})


def expand_allowlist(root: Path, allowlist: tuple[str, ...] = ALLOWLIST) -> tuple[list[Path], list[str]]:
    """Expand allowlist entries into sorted file paths and missing-entry errors."""
    files: list[Path] = []
    errors: list[str] = []
    for entry in allowlist:
        target = root / entry
        if not target.exists():
            errors.append(f"{entry}: missing_allowlisted_path")
            continue
        if target.is_dir():
            if target.is_symlink():
                errors.append(f"{entry}: symlink_not_allowed")
                continue
            for child in sorted(p for p in target.rglob("*") if p.is_file()):
                if child.is_symlink():
                    rel = child.relative_to(root).as_posix()
                    errors.append(f"{rel}: symlink_not_allowed")
                    continue
                files.append(child)
        elif target.is_file():
            if target.is_symlink():
                errors.append(f"{entry}: symlink_not_allowed")
                continue
            files.append(target)
        else:
            errors.append(f"{entry}: unsupported_file_type")
    return files, errors


def check_gitignore(gitignore_path: Path) -> list[str]:
    """Verify .gitignore explicitly ignores required private/local artifacts."""
    if not gitignore_path.is_file():
        return [".gitignore: missing_gitignore"]
    try:
        lines = gitignore_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return [".gitignore: unreadable_file"]

    active_rules = {
        line.strip()
        for line in lines
        if line.strip() and not line.strip().startswith("#") and not line.strip().startswith("!")
    }
    violations: list[str] = []
    for label, accepted in REQUIRED_GITIGNORE_RULES:
        if not any(pat in active_rules for pat in accepted):
            violations.append(f".gitignore: missing_ignore_rule({label})")
    return violations


def scan_file_content(
    rel_path: str,
    text: str,
    *,
    apply_exemptions: bool = True,
) -> list[str]:
    """Scan a single file's text and return 'path: rule_name' violations (never matched values)."""
    exempt = RULE_EXEMPTIONS.get(rel_path, frozenset()) if apply_exemptions else frozenset()
    violations: list[str] = []

    for rule_name, pattern in FORBIDDEN_RULES:
        if rule_name in exempt:
            continue
        if pattern.search(text) is not None:
            violations.append(f"{rel_path}: {rule_name}")

    if "host_home_linux" in exempt:
        for match in REAL_HOME_RE.finditer(text):
            if match.group(0) not in SAFE_HOME_PLACEHOLDERS:
                violations.append(f"{rel_path}: host_home_linux_real_path")
                break

    return violations


def check_release(root: Path = REPO_ROOT, allowlist: tuple[str, ...] = ALLOWLIST) -> list[str]:
    """Run the full public release sanitization check against root."""
    files, violations = expand_allowlist(root, allowlist)
    violations.extend(check_gitignore(root / ".gitignore"))

    for file_path in files:
        rel_path = file_path.relative_to(root).as_posix()
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            violations.append(f"{rel_path}: unreadable_file")
            continue
        violations.extend(scan_file_content(rel_path, text, apply_exemptions=True))

    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify allowlisted SiliconGuard files are safe for public release."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory to scan (default: repo root)",
    )
    args = parser.parse_args(argv)

    violations = check_release(args.root.resolve())
    if violations:
        for item in violations:
            print(f"RELEASE_CHECK_FAIL: {item}", file=sys.stderr)
        return 1

    print("RELEASE_CHECK_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
