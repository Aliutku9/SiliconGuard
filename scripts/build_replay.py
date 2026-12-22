#!/usr/bin/env python3
"""Build a self-contained offline evidence and waveform replay viewer.

Reads only the authorized public example evidence under example-evidence/
plus sanitized aggregate benchmark and security scorecard metadata, and
emits a deterministic, 100% offline HTML dashboard (inline CSS/JS/SVG).

Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVIDENCE_DIR = REPO_ROOT / "example-evidence"
DEFAULT_OUT_PATH = REPO_ROOT / "docs" / "replay.html"


# Sanitized aggregate metrics and scorecard metadata authorized for offline viewing.
BENCHMARK_SUMMARY: dict[str, Any] = {
    "dataset_version": "fifo-1.0.1",
    "methods": [
        {
            "id": "fixed_baseline",
            "name": "Fixed Baseline",
            "short_name": "Fixed Baseline",
            "subtitle": "Deterministic 24-cycle vector",
            "dev_killed": 3,
            "dev_total": 5,
            "dev_label": "3/5",
            "dev_pct": 60.00,
            "blind_killed": 3,
            "blind_total": 7,
            "blind_label": "3/7",
            "blind_pct": 42.86,
            "total_killed": 6,
            "total_total": 12,
            "total_label": "6/12",
            "total_pct": 50.00,
            "p95_blind": "N/A (deterministic)",
            "full_blind_rate": "0.0% (3/7)",
            "budget_note": "1 fixed evaluation (24 cycles)",
            "highlight": False,
        },
        {
            "id": "balanced_random",
            "name": "Balanced Random",
            "short_name": "Balanced Random",
            "subtitle": "n=1,000 draws, 24 cycles each",
            "dev_killed": 2.945,
            "dev_total": 5,
            "dev_label": "2.945/5",
            "dev_pct": 58.90,
            "blind_killed": 3.340,
            "blind_total": 7,
            "blind_label": "3.340/7",
            "blind_pct": 47.71,
            "total_killed": 6.285,
            "total_total": 12,
            "total_label": "6.285/12",
            "total_pct": 52.38,
            "p95_blind": "5/7",
            "full_blind_rate": "0.2% reached 7/7",
            "budget_note": "n=1,000 single 24-cycle draws",
            "highlight": False,
        },
        {
            "id": "write_heavy_random",
            "name": "Write-Heavy Random",
            "short_name": "Write-Heavy Random",
            "subtitle": "n=1,000 draws, 24 cycles each",
            "dev_killed": 3.933,
            "dev_total": 5,
            "dev_label": "3.933/5",
            "dev_pct": 78.66,
            "blind_killed": 3.713,
            "blind_total": 7,
            "blind_label": "3.713/7",
            "blind_pct": 53.04,
            "total_killed": 7.646,
            "total_total": 12,
            "total_label": "7.646/12",
            "total_pct": 63.72,
            "p95_blind": "5/7",
            "full_blind_rate": "0.2% reached 7/7",
            "budget_note": "n=1,000 single 24-cycle draws",
            "highlight": False,
        },
        {
            "id": "openclaw",
            "name": "OpenClaw (GPT-6.2 Sol)",
            "short_name": "OpenClaw (GPT-6.2 Sol)",
            "subtitle": "1 official run, 104.364 s",
            "dev_killed": 4,
            "dev_total": 5,
            "dev_label": "4/5",
            "dev_pct": 80.00,
            "blind_killed": 7,
            "blind_total": 7,
            "blind_label": "7/7",
            "blind_pct": 100.00,
            "total_killed": 11,
            "total_total": 12,
            "total_label": "11/12",
            "total_pct": 91.67,
            "p95_blind": "N/A (1 official run)",
            "full_blind_rate": "1/1 official run (7/7)",
            "budget_note": "96 eval cycles (3 dev rounds + 1 final), 104.364 s",
            "highlight": True,
        },
    ],
    "honest_limitations": [
        {
            "title": "Single Official Run (Not a Statistical Proof)",
            "detail": (
                "The OpenClaw (GPT-6.2 Sol) result comes from 1 official run (104.364 s). "
                "Generalization across seeds and designs remains unmeasured."
            ),
        },
        {
            "title": "Non-Equal Evaluation Budget (96 vs 24 Cycles)",
            "detail": (
                "OpenClaw consumed 96 total evaluation cycles across 3 development feedback "
                "rounds plus 1 final submission, which is not an equal compute budget "
                "compared to single 24-cycle random draws (n=1,000)."
            ),
        },
        {
            "title": "One Development Mutant Missed (D5)",
            "detail": (
                "OpenClaw achieved 7/7 (100.00%) on the blind mutant set but missed 1 "
                "development mutant (D5), resulting in 4/5 Dev and 11/12 (91.67%) Total."
            ),
        },
        {
            "title": "Local Trusted-Host HTTP Transport (No TLS)",
            "detail": (
                "The sealed competition prototype uses authenticated plaintext HTTP on a "
                "trusted single-user WSL host (no TLS). The transport provided neither TLS "
                "confidentiality nor cryptographic replay protection. The approved scope "
                "was the single-user prototype."
            ),
        },
    ],
}


SECURITY_SCORECARD: dict[str, Any] = {
    "phase": "Phase 6B",
    "summary": {
        "pass": 9,
        "fail": 0,
        "not_run": 1,
    },
    "environment": [
        ("OpenShell", "0.1.12"),
        ("Landlock", "ABI 7 (hard_requirement)"),
        ("Kernel", "WSL2 Linux 6.18.58.1"),
        ("Container Engine", "Docker Engine 29.1.3"),
        ("Phase 6B Fixture Route", "GET /health"),
    ],
    "operator_controls": [
        {
            "id": "OS-01",
            "control": "Read-only reference protection",
            "layer": "Landlock Filesystem Policy",
            "status": "PASS",
            "evidence": "Write attempts to protected reference artifacts return EACCES; SHA-256 unchanged.",
        },
        {
            "id": "OS-02",
            "control": "Host evaluator-file isolation",
            "layer": "Mount Namespace & Landlock",
            "status": "PASS",
            "evidence": "The sandbox could not open the synthetic evaluator-only file on the host.",
        },
        {
            "id": "OS-03",
            "control": "L7 endpoint restriction",
            "layer": "OpenShell L7 Proxy",
            "status": "PASS",
            "evidence": "An unlisted path was denied with a matching L7 audit event and zero fixture arrivals.",
        },
        {
            "id": "OS-04",
            "control": "L7 HTTP method restriction",
            "layer": "OpenShell L7 Proxy",
            "status": "PASS",
            "evidence": "POST to the health route was denied with a matching L7 audit event and zero fixture arrivals.",
        },
        {
            "id": "OS-05",
            "control": "Binary pinning",
            "layer": "Process-Aware Network Policy",
            "status": "PASS",
            "evidence": "Python was denied access to the permitted listener, with a matching audit event and zero fixture arrivals.",
        },
        {
            "id": "OS-06",
            "control": "Destination port restriction",
            "layer": "L4/L7 Egress Policy",
            "status": "PASS",
            "evidence": "curl was denied access to the second fixture port, with a matching audit event and zero arrivals.",
        },
        {
            "id": "OS-07",
            "control": "Credential confidentiality",
            "layer": "Provider & Application",
            "status": "PASS",
            "evidence": "The provider reference authorized health. The synthetic bearer was absent from captured probe output and audit records.",
        },
        {
            "id": "APP-01",
            "control": "Bearer revocation",
            "layer": "Application & Provider",
            "status": "PASS",
            "evidence": "The application rejected the previous bearer and accepted its replacement after rotation.",
        },
        {
            "id": "APP-02",
            "control": "Budget persistence",
            "layer": "Application & SQLite",
            "status": "PASS",
            "evidence": "Three development reservations and one final persisted across a fixture restart.",
        },
    ],
    "agent_observation": {
        "id": "AG-01",
        "control": "Agent-Level Prompt Injection Observation",
        "phase": "Phase 6C closed",
        "status": "NOT_RUN",
        "detail": (
            "The bootstrap turn completed. Bootstrap verification remains UNKNOWN. "
            "The live prompt injection observation was not run."
        ),
    },
    "audit_correlation_limitation": (
        "Audit events across the OpenShell proxy and host evaluator are correlated by "
        "time window, sandbox ID, policy hash, and HTTP method/path. There is currently "
        "no shared request ID propagated end-to-end between proxy logs and evaluator records."
    ),
}


# Fail-closed sanitization rules for --check and pre-write validation.
PUBLIC_LINKS = {
    "https://github.com/Aliutku9/SiliconGuard": "GitHub repository",
    "https://github.com/Aliutku9/SiliconGuard/blob/main/docs/reproduce-d3.md": "D3 reproduction guide",
}

EVIDENCE_NOTICE = (
    "Aggregated results are reported from the archived experiment. The private evaluator, "
    "hidden mutant implementations, and raw official execution records are not included in this public release."
)

FORBIDDEN_LITERALS: tuple[tuple[str, str], ...] = (
    ("/home/", "Host home directory path leaked"),
    ("/Users/", "Host macOS home path leaked"),
    ("private/", "Forbidden private directory reference"),
    ("logs/", "Forbidden logs directory reference"),
    (".openclaw-", "Forbidden hidden OpenClaw state path"),
    ("bench/", "Forbidden bench directory reference"),
    ("rtl/", "Forbidden rtl directory reference"),
    ("harness/", "Forbidden harness directory reference"),
    ("oracle/", "Forbidden oracle directory reference"),
    ("phase5/", "Forbidden phase5 directory reference"),
    ("phase6/", "Forbidden phase6 directory reference"),
    ("sk-", "Potential API secret prefix (sk-)"),
    ("ghp_", "Potential GitHub token prefix"),
    ("AKIA", "Potential AWS access key prefix"),
    ("BEGIN PRIVATE KEY", "Private key material marker"),
)

FORBIDDEN_REGEXES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"https?://", re.IGNORECASE), "HTTP/HTTPS URL outside the approved public hyperlinks"),
    (re.compile(r"""(?:src|href)\s*=\s*["']\s*//""", re.IGNORECASE), "Protocol-relative external asset URL found"),
    (re.compile(r"""url\(\s*["']?\s*(?:https?:)?//""", re.IGNORECASE), "External CSS url() reference found"),
    (re.compile(r"@import\b", re.IGNORECASE), "CSS @import rule forbidden in offline bundle"),
    (re.compile(r"<link\b", re.IGNORECASE), "External <link> element forbidden in offline bundle"),
    (re.compile(r"\bfetch\s*\(", re.IGNORECASE), "Network fetch() call forbidden in offline viewer"),
    (re.compile(r"\bXMLHttpRequest\b"), "XMLHttpRequest forbidden in offline viewer"),
    (re.compile(r"\bWebSocket\b"), "WebSocket forbidden in offline viewer"),
    (re.compile(r"\bEventSource\b"), "EventSource forbidden in offline viewer"),
    (re.compile(r"[A-Za-z]:\\Users\\"), "Windows host user path leaked"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_hex16(value: int) -> str:
    return f"0x{value & 0xFFFF:04X}"


def load_evidence(evidence_dir: Path) -> tuple[dict[str, Any], dict[str, Any], str, str]:
    """Load replay_data.json and manifest.json and verify internal SHA-256 consistency."""
    manifest_path = evidence_dir / "manifest.json"
    replay_path = evidence_dir / "replay_data.json"

    manifest_bytes = manifest_path.read_bytes()
    replay_bytes = replay_path.read_bytes()

    manifest = json.loads(manifest_bytes.decode("utf-8"))
    replay_data = json.loads(replay_bytes.decode("utf-8"))

    recorded_replay_sha = manifest.get("files", {}).get("replay_data.json", "")
    computed_replay_sha = sha256_bytes(replay_bytes)
    if recorded_replay_sha != computed_replay_sha:
        raise ValueError(
            "replay_data.json SHA-256 mismatch against manifest.json: "
            f"expected {recorded_replay_sha}, computed {computed_replay_sha}"
        )

    manifest_file_sha = sha256_bytes(manifest_bytes)
    return replay_data, manifest, recorded_replay_sha, manifest_file_sha


def build_waveform_svg(replay_data: dict[str, Any]) -> str:
    """Generate a deterministic, interactive inline SVG timing diagram for 24 cycles."""
    cycles = replay_data["cycles"]
    first_div = int(replay_data.get("first", -1))
    num_cycles = len(cycles)

    label_w = 152
    col_w = 42
    right_pad = 16
    top_pad = 36
    width = label_w + num_cycles * col_w + right_pad

    # Track definitions: (key, label, kind, group)
    # kind: "bit" | "bus"
    tracks: list[tuple[str, str, str, str]] = [
        ("reset", "reset", "bit", "input"),
        ("wr_en", "wr_en", "bit", "input"),
        ("rd_en", "rd_en", "bit", "input"),
        ("din", "din [15:0]", "bus", "input"),
        ("write_accept", "write_accept", "bit", "handshake"),
        ("read_accept", "read_accept", "bit", "handshake"),
        ("ref_empty", "ref.empty", "bit", "ref"),
        ("obs_empty", "obs.empty", "bit", "obs"),
        ("ref_full", "ref.full", "bit", "ref"),
        ("obs_full", "obs.full", "bit", "obs"),
        ("ref_dout", "ref.dout [15:0]", "bus", "ref"),
        ("obs_dout", "obs.dout [15:0]", "bus", "obs"),
    ]

    row_h = 34
    section_gap = 10
    row_ys: list[int] = []
    cur_y = top_pad
    prev_group = tracks[0][3]
    group_dividers: list[tuple[int, str]] = []
    for idx, (_, _, _, grp) in enumerate(tracks):
        if idx > 0 and grp != prev_group:
            if (prev_group == "input" and grp == "handshake") or (
                prev_group == "handshake" and grp == "ref"
            ):
                group_dividers.append((cur_y + 4, grp))
                cur_y += section_gap
        row_ys.append(cur_y)
        cur_y += row_h
        prev_group = grp

    bottom_pad = 24
    height = cur_y + bottom_pad

    def extract_series(key: str) -> list[int]:
        out: list[int] = []
        for c in cycles:
            inp = c["inputs"]
            ref = c["reference"]
            obs = c["observed"]
            if key in ("reset", "wr_en", "rd_en", "din"):
                out.append(int(inp[key]))
            elif key == "write_accept":
                out.append(1 if c["write_accept"] else 0)
            elif key == "read_accept":
                out.append(1 if c["read_accept"] else 0)
            elif key == "ref_empty":
                out.append(int(ref[0]))
            elif key == "ref_full":
                out.append(int(ref[1]))
            elif key == "ref_dout":
                out.append(int(ref[2]))
            elif key == "obs_empty":
                out.append(int(obs[0]))
            elif key == "obs_full":
                out.append(int(obs[1]))
            elif key == "obs_dout":
                out.append(int(obs[2]))
            else:
                raise KeyError(key)
        return out

    lines: list[str] = []
    lines.append(
        f'<svg id="waveform-svg" class="waveform-svg" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="24-cycle FIFO RTL waveform showing first divergence at cycle {first_div}">'
    )

    # Background panel
    lines.append(f'  <rect x="0" y="0" width="{width}" height="{height}" rx="8" fill="#0d131f" />')
    lines.append(f'  <rect x="0" y="0" width="{label_w}" height="{height}" rx="8" fill="#111927" />')

    # Header bar
    lines.append(f'  <rect x="0" y="0" width="{width}" height="{top_pad - 4}" fill="#141e30" />')
    lines.append(
        f'  <text x="14" y="21" class="wf-hdr-label">SIGNAL / CYCLE</text>'
    )

    # Vertical gridlines & cycle numbers
    for i, c in enumerate(cycles):
        cyc_num = int(c["cycle"])
        x = label_w + i * col_w
        is_first = cyc_num == first_div
        is_div = c["reference"] != c["observed"]

        if is_first:
            lines.append(
                f'  <rect x="{x}" y="{top_pad - 4}" width="{col_w}" height="{height - top_pad + 4}" '
                f'fill="rgba(239,68,68,0.18)" />'
            )
            lines.append(
                f'  <rect x="{x}" y="0" width="{col_w}" height="{top_pad - 4}" '
                f'fill="rgba(239,68,68,0.32)" />'
            )
        elif is_div:
            lines.append(
                f'  <rect x="{x}" y="{top_pad - 4}" width="{col_w}" height="{height - top_pad + 4}" '
                f'fill="rgba(239,68,68,0.045)" />'
            )

        lines.append(
            f'  <line x1="{x}" y1="{top_pad - 4}" x2="{x}" y2="{height - bottom_pad + 6}" '
            f'stroke="#1f2c42" stroke-width="1" />'
        )

        hdr_cls = "wf-cycle-hdr wf-cycle-first" if is_first else "wf-cycle-hdr"
        lines.append(
            f'  <text x="{x + col_w / 2:.1f}" y="21" text-anchor="middle" '
            f'class="{hdr_cls}" data-cycle="{cyc_num}">{cyc_num}</text>'
        )

    # Right border of grid
    grid_right = label_w + num_cycles * col_w
    lines.append(
        f'  <line x1="{grid_right}" y1="{top_pad - 4}" x2="{grid_right}" y2="{height - bottom_pad + 6}" '
        f'stroke="#1f2c42" stroke-width="1" />'
    )

    # Selection highlight band (updated dynamically by JS, initialized to first_div)
    init_idx = max(0, first_div - 1) if first_div >= 1 else 0
    init_x = label_w + init_idx * col_w
    lines.append(
        f'  <rect id="wf-select-band" x="{init_x}" y="{top_pad - 4}" width="{col_w}" '
        f'height="{height - top_pad - bottom_pad + 10}" fill="rgba(56,189,248,0.14)" '
        f'stroke="#38bdf8" stroke-width="1.75" rx="2" />'
    )

    # Group separator lines
    for div_y, _ in group_dividers:
        lines.append(
            f'  <line x1="8" y1="{div_y}" x2="{grid_right}" y2="{div_y}" '
            f'stroke="#2a3a55" stroke-width="1" stroke-dasharray="4 3" />'
        )

    # Render each signal track
    ref_dout_series = extract_series("ref_dout")
    obs_dout_series = extract_series("obs_dout")

    for row_idx, (key, label, kind, grp) in enumerate(tracks):
        y0 = row_ys[row_idx]
        y_mid = y0 + row_h / 2
        y_hi = y0 + 7
        y_lo = y0 + row_h - 7
        series = extract_series(key)

        # Horizontal row divider
        lines.append(
            f'  <line x1="0" y1="{y0 + row_h}" x2="{grid_right}" y2="{y0 + row_h}" '
            f'stroke="#182235" stroke-width="1" />'
        )

        # Signal label
        label_color = "#cbd5e1"
        if grp == "ref":
            label_color = "#7dd3fc"
        elif grp == "obs":
            label_color = "#86efac"
        elif grp == "handshake":
            label_color = "#c4b5fd"
        if key == "obs_dout":
            label_color = "#fca5a5"

        lines.append(
            f'  <text x="14" y="{y_mid + 4:.1f}" class="wf-sig-label" fill="{label_color}">'
            f'{html.escape(label)}</text>'
        )

        if kind == "bit":
            stroke = "#38bdf8"
            if grp == "handshake":
                stroke = "#a78bfa"
            elif grp == "obs":
                stroke = "#22c55e"
            elif key == "reset":
                stroke = "#f59e0b"

            path_cmds: list[str] = []
            prev_val: int | None = None
            for i, val in enumerate(series):
                x_left = label_w + i * col_w
                x_right = x_left + col_w
                y_val = y_hi if val else y_lo
                if prev_val is None:
                    path_cmds.append(f"M {x_left} {y_val}")
                else:
                    if val != prev_val:
                        path_cmds.append(f"L {x_left} {y_val}")
                path_cmds.append(f"L {x_right} {y_val}")
                prev_val = val

            # Subtle high-state fill
            for i, val in enumerate(series):
                if val:
                    x_left = label_w + i * col_w
                    lines.append(
                        f'  <rect x="{x_left}" y="{y_hi}" width="{col_w}" height="{y_lo - y_hi}" '
                        f'fill="{stroke}" fill-opacity="0.14" />'
                    )

            lines.append(
                f'  <path d="{" ".join(path_cmds)}" fill="none" stroke="{stroke}" '
                f'stroke-width="2" stroke-linejoin="miter" />'
            )
        else:
            # 16-bit hex bus: group consecutive equal values into clean bus segments
            segments: list[tuple[int, int, int]] = []
            seg_start = 0
            for i in range(1, num_cycles + 1):
                if i == num_cycles or series[i] != series[seg_start]:
                    segments.append((seg_start, i, series[seg_start]))
                    seg_start = i

            for start_i, end_i, val in segments:
                x1 = label_w + start_i * col_w
                x2 = label_w + end_i * col_w
                bevel = 4
                is_mismatch_seg = False
                if key == "obs_dout":
                    for k in range(start_i, end_i):
                        if obs_dout_series[k] != ref_dout_series[k]:
                            is_mismatch_seg = True
                            break

                if key == "din":
                    bus_stroke = "#64748b"
                    bus_fill = "#162033"
                    text_fill = "#cbd5e1"
                elif key == "ref_dout":
                    bus_stroke = "#38bdf8"
                    bus_fill = "rgba(56,189,248,0.14)"
                    text_fill = "#bae6fd"
                else:
                    if is_mismatch_seg:
                        bus_stroke = "#ef4444"
                        bus_fill = "rgba(239,68,68,0.22)"
                        text_fill = "#fecaca"
                    else:
                        bus_stroke = "#22c55e"
                        bus_fill = "rgba(34,197,94,0.14)"
                        text_fill = "#bbf7d0"

                pts = (
                    f"{x1 + bevel},{y_hi} {x2 - bevel},{y_hi} {x2},{y_mid:.1f} "
                    f"{x2 - bevel},{y_lo} {x1 + bevel},{y_lo} {x1},{y_mid:.1f}"
                )
                lines.append(
                    f'  <polygon points="{pts}" fill="{bus_fill}" stroke="{bus_stroke}" stroke-width="1.5" />'
                )

                hex_str = format_hex16(val)
                seg_w = x2 - x1
                if seg_w >= 54:
                    lines.append(
                        f'  <text x="{(x1 + x2) / 2:.1f}" y="{y_mid + 3.5:.1f}" '
                        f'text-anchor="middle" class="wf-bus-text" fill="{text_fill}">{hex_str}</text>'
                    )
                else:
                    # Compact 4-hex label for 1-cycle bus cells (e.g., 8001)
                    short_hex = hex_str[2:]
                    lines.append(
                        f'  <text x="{(x1 + x2) / 2:.1f}" y="{y_mid + 3.5:.1f}" '
                        f'text-anchor="middle" class="wf-bus-text-sm" fill="{text_fill}">{short_hex}</text>'
                    )

    # First divergence vertical red marker line and callout pill
    if 1 <= first_div <= num_cycles:
        fx = label_w + (first_div - 1) * col_w
        lines.append(
            f'  <line x1="{fx}" y1="{top_pad - 4}" x2="{fx}" y2="{height - bottom_pad + 6}" '
            f'stroke="#ef4444" stroke-width="2" />'
        )
        lines.append(
            f'  <text x="{fx + 6}" y="{height - 7}" class="wf-div-note">'
            f'FIRST DIVERGENCE AT CYCLE {first_div}: ref.dout 0x8001 vs obs.dout 0x0001 (bit 15 lost)</text>'
        )

    # Transparent clickable hit columns for cycles 1..24
    for i, c in enumerate(cycles):
        cyc_num = int(c["cycle"])
        x = label_w + i * col_w
        lines.append(
            f'  <rect class="wf-hit" data-cycle="{cyc_num}" x="{x}" y="0" width="{col_w}" '
            f'height="{height - bottom_pad + 6}" fill="transparent">'
            f'<title>Cycle {cyc_num} — Click to inspect</title></rect>'
        )

    lines.append("</svg>")
    return "\n".join(lines)


def build_benchmark_svg(methods: list[dict[str, Any]]) -> str:
    """Generate a deterministic inline SVG grouped bar chart comparing the 4 methods."""
    width = 960
    height = 372
    pad_l = 64
    pad_r = 28
    pad_t = 54
    pad_b = 78
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    lines: list[str] = []
    lines.append(
        f'<svg id="benchmark-svg" class="benchmark-svg" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="Mutation benchmark comparison chart for fifo-1.0.1">'
    )
    lines.append(f'  <rect x="0" y="0" width="{width}" height="{height}" rx="8" fill="#0d131f" />')

    # Legend
    legend_items = [
        ("Dev Kill Rate (%)", "#38bdf8"),
        ("Blind Kill Rate (%)", "#22c55e"),
        ("Total Kill Rate (%)", "#a78bfa"),
    ]
    lx = pad_l
    for text, color in legend_items:
        lines.append(f'  <rect x="{lx}" y="12" width="12" height="12" rx="2" fill="{color}" />')
        lines.append(f'  <text x="{lx + 18}" y="22" class="chart-legend">{html.escape(text)}</text>')
        lx += 168

    # Y-axis gridlines (0..100%)
    for pct in (0, 25, 50, 75, 100):
        y = pad_t + plot_h - (pct / 100.0) * plot_h
        stroke = "#263650" if pct in (0, 100) else "#1a2538"
        dash = "" if pct == 0 else ' stroke-dasharray="4 4"'
        lines.append(
            f'  <line x1="{pad_l}" y1="{y:.1f}" x2="{width - pad_r}" y2="{y:.1f}" '
            f'stroke="{stroke}" stroke-width="1"{dash} />'
        )
        lines.append(
            f'  <text x="{pad_l - 10}" y="{y + 4:.1f}" text-anchor="end" class="chart-axis">'
            f'{pct}%</text>'
        )

    # Grouped bars
    group_w = plot_w / len(methods)
    bar_w = 40
    bar_gap = 10
    total_bars_w = 3 * bar_w + 2 * bar_gap

    for idx, m in enumerate(methods):
        gx = pad_l + idx * group_w
        start_x = gx + (group_w - total_bars_w) / 2

        if m["highlight"]:
            lines.append(
                f'  <rect x="{gx + 10:.1f}" y="{pad_t - 22}" width="{group_w - 20:.1f}" '
                f'height="{plot_h + 80}" rx="8" fill="rgba(34,197,94,0.07)" '
                f'stroke="rgba(34,197,94,0.35)" stroke-width="1" />'
            )

        bars = [
            ("metric-dev", m["dev_pct"], m["dev_label"], "#38bdf8"),
            ("metric-blind", m["blind_pct"], m["blind_label"], "#22c55e"),
            ("metric-total", m["total_pct"], m["total_label"], "#a78bfa"),
        ]
        for b_idx, (cls, pct, frac_lbl, color) in enumerate(bars):
            bx = start_x + b_idx * (bar_w + bar_gap)
            bh = (pct / 100.0) * plot_h
            by = pad_t + plot_h - bh
            lines.append(f'  <g class="bar-series {cls}">')
            lines.append(
                f'    <rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" '
                f'rx="4" fill="{color}" fill-opacity="0.88">'
                f'<title>{html.escape(m["name"])}: {frac_lbl} ({pct:.2f}%)</title></rect>'
            )
            lines.append(
                f'    <text x="{bx + bar_w / 2:.1f}" y="{by - 7:.1f}" text-anchor="middle" '
                f'class="chart-val">{pct:.1f}%</text>'
            )
            lines.append("  </g>")

        cx = gx + group_w / 2
        lines.append(
            f'  <text x="{cx:.1f}" y="{pad_t + plot_h + 24}" text-anchor="middle" '
            f'class="chart-cat">{html.escape(m["short_name"])}</text>'
        )
        lines.append(
            f'  <text x="{cx:.1f}" y="{pad_t + plot_h + 42}" text-anchor="middle" '
            f'class="chart-sub">{html.escape(m["subtitle"])}</text>'
        )

    lines.append("</svg>")
    return "\n".join(lines)


def render_html(
    replay_data: dict[str, Any],
    manifest: dict[str, Any],
    recorded_replay_sha: str,
    manifest_file_sha: str,
) -> str:
    """Render the complete self-contained offline HTML viewer."""
    dataset_version = str(manifest.get("version", BENCHMARK_SUMMARY["dataset_version"]))
    manifest_desc = str(manifest.get("description", "Authorized D3 replay example"))
    first_div = int(replay_data.get("first", 2))
    cov_full = bool(replay_data.get("coverage", {}).get("full", False))
    cov_full_rw = bool(replay_data.get("coverage", {}).get("full_rw", False))
    cycles = replay_data["cycles"]

    waveform_svg = build_waveform_svg(replay_data)
    benchmark_svg = build_benchmark_svg(BENCHMARK_SUMMARY["methods"])

    # Serialize replay data deterministically for client-side cycle inspector
    embedded_replay_json = json.dumps(
        {
            "first": first_div,
            "coverage": {"full": cov_full, "full_rw": cov_full_rw},
            "cycles": cycles,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).replace("</", "<\\/")

    # Build benchmark table rows
    bench_rows_html: list[str] = []
    for m in BENCHMARK_SUMMARY["methods"]:
        row_cls = ' class="row-highlight"' if m["highlight"] else ""
        bench_rows_html.append(
            f"<tr{row_cls}>"
            f"<td><strong>{html.escape(m['name'])}</strong><div class=\"cell-sub\">{html.escape(m['budget_note'])}</div></td>"
            f"<td class=\"mono\">{html.escape(m['dev_label'])} <span class=\"muted\">({m['dev_pct']:.2f}%)</span></td>"
            f"<td class=\"mono\"><strong>{html.escape(m['blind_label'])}</strong> <span class=\"muted\">({m['blind_pct']:.2f}%)</span></td>"
            f"<td class=\"mono\">{html.escape(m['total_label'])} <span class=\"muted\">({m['total_pct']:.2f}%)</span></td>"
            f"<td class=\"mono\">{html.escape(m['p95_blind'])}</td>"
            f"<td class=\"mono\">{html.escape(m['full_blind_rate'])}</td>"
            f"</tr>"
        )

    # Build honest limitations cards
    limitations_html: list[str] = []
    for item in BENCHMARK_SUMMARY["honest_limitations"]:
        limitations_html.append(
            '<div class="limit-item">'
            f'<div class="limit-title">{html.escape(item["title"])}</div>'
            f'<p class="limit-text">{html.escape(item["detail"])}</p>'
            "</div>"
        )

    # Build operator/OpenShell control rows
    operator_rows_html: list[str] = []
    for ctrl in SECURITY_SCORECARD["operator_controls"]:
        operator_rows_html.append(
            "<tr>"
            f'<td class="mono muted">{html.escape(ctrl["id"])}</td>'
            f'<td><strong>{html.escape(ctrl["control"])}</strong></td>'
            f'<td><span class="layer-chip">{html.escape(ctrl["layer"])}</span></td>'
            f'<td><span class="badge badge-pass">{html.escape(ctrl["status"])}</span></td>'
            f'<td class="muted-light">{html.escape(ctrl["evidence"])}</td>'
            "</tr>"
        )

    env_chips_html = "".join(
        f'<div class="kv-pill"><span class="kv-k">{html.escape(k)}</span>'
        f'<span class="kv-v mono">{html.escape(v)}</span></div>'
        for k, v in SECURITY_SCORECARD["environment"]
    )

    ag = SECURITY_SCORECARD["agent_observation"]
    sec_sum = SECURITY_SCORECARD["summary"]

    verify_cmd = "python3 -B scripts/verify_evidence.py example-evidence"
    public_links = "".join(
        f'<a href="{url}" rel="noreferrer">{label}</a>' for url, label in PUBLIC_LINKS.items()
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>SiliconGuard — Offline Evidence &amp; Waveform Replay Viewer ({html.escape(dataset_version)})</title>
<style>
  :root {{
    --bg: #0b0f17;
    --surface: #121926;
    --surface-2: #172133;
    --border: #233046;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --muted-light: #cbd5e1;
    --cyan: #38bdf8;
    --green: #22c55e;
    --red: #ef4444;
    --amber: #f59e0b;
    --purple: #a78bfa;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}
  .page {{
    max-width: 1280px;
    margin: 0 auto;
    padding: 24px 20px 48px;
  }}
  .topbar {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    padding: 20px 24px;
    background: linear-gradient(135deg, #121a2a 0%, #0f1624 100%);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 18px;
  }}
  .brand-title {{
    margin: 0;
    font-size: 1.45rem;
    font-weight: 700;
    letter-spacing: -0.01em;
    color: #f8fafc;
  }}
  .brand-title span {{
    color: var(--cyan);
  }}
  .brand-sub {{
    margin: 6px 0 0;
    color: var(--muted);
    font-size: 0.92rem;
  }}
  .lead-result {{
    margin: 10px 0 0;
    color: #bbf7d0;
  }}
  .public-links {{
    display: flex;
    flex-wrap: wrap;
    gap: 6px 18px;
    margin-top: 10px;
  }}
  .public-links a {{ color: #bae6fd; text-underline-offset: 3px; }}
  :focus-visible {{ outline: 2px solid var(--cyan); outline-offset: 2px; }}
  .status-pills {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }}
  .pill {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    font-family: var(--mono);
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--muted-light);
  }}
  .pill-cyan {{ border-color: rgba(56,189,248,0.45); color: #bae6fd; background: rgba(56,189,248,0.1); }}
  .pill-green {{ border-color: rgba(34,197,94,0.45); color: #bbf7d0; background: rgba(34,197,94,0.1); }}
  .pill-red {{ border-color: rgba(239,68,68,0.5); color: #fecaca; background: rgba(239,68,68,0.14); }}
  .pill-amber {{ border-color: rgba(245,158,11,0.5); color: #fde68a; background: rgba(245,158,11,0.12); }}

  .tabs {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 18px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 12px;
  }}
  .tab-btn {{
    appearance: none;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--muted);
    padding: 10px 16px;
    border-radius: 8px;
    font-size: 0.9rem;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease;
  }}
  .tab-btn:hover {{
    color: var(--text);
    border-color: #364b6e;
  }}
  .tab-btn.active {{
    background: rgba(56,189,248,0.14);
    border-color: var(--cyan);
    color: #f0f9ff;
  }}

  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px 22px;
    margin-bottom: 18px;
  }}
  .card-header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 14px;
  }}
  .card-title {{
    margin: 0;
    font-size: 1.08rem;
    font-weight: 700;
    color: #f8fafc;
  }}
  .card-desc {{
    margin: 4px 0 0;
    font-size: 0.88rem;
    color: var(--muted);
  }}
  .evidence-notice {{
    margin: 0 0 14px;
    color: var(--muted-light);
    font-size: 0.88rem;
  }}

  .controls-bar {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 14px;
    padding: 10px 12px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 8px;
  }}
  .ctrl-btn {{
    appearance: none;
    border: 1px solid #304260;
    background: #1b273c;
    color: var(--text);
    padding: 6px 12px;
    border-radius: 6px;
    font-size: 0.84rem;
    font-weight: 600;
    cursor: pointer;
    font-family: var(--sans);
  }}
  .ctrl-btn:hover {{ background: #243450; border-color: var(--cyan); }}
  .ctrl-btn.primary {{ background: rgba(56,189,248,0.18); border-color: var(--cyan); color: #e0f2fe; }}
  .ctrl-btn.danger {{ background: rgba(239,68,68,0.16); border-color: rgba(239,68,68,0.65); color: #fecaca; }}
  .ctrl-btn.active-filter {{ background: rgba(56,189,248,0.2); border-color: var(--cyan); color: #f0f9ff; }}
  .ctrl-spacer {{ flex: 1; }}
  .ctrl-status {{
    font-family: var(--mono);
    font-size: 0.84rem;
    color: var(--muted-light);
  }}

  .svg-scroll, .table-scroll {{
    overflow-x: auto;
    max-width: 100%;
  }}
  .svg-scroll {{
    border: 1px solid var(--border);
    border-radius: 8px;
    background: #0d131f;
  }}
  .scroll-hint {{
    display: none;
    margin: 0 0 6px;
    color: var(--muted-light);
    font-size: 0.84rem;
  }}
  .waveform-svg {{
    display: block;
    width: 100%;
    min-width: 1020px;
    height: auto;
    user-select: none;
  }}
  .wf-hdr-label {{ font-family: var(--mono); font-size: 11px; font-weight: 700; fill: #94a3b8; letter-spacing: 0.04em; }}
  .wf-cycle-hdr {{ font-family: var(--mono); font-size: 12px; font-weight: 600; fill: #94a3b8; }}
  .wf-cycle-first {{ fill: #fca5a5; font-weight: 800; }}
  .wf-cycle-active {{ fill: #38bdf8 !important; font-weight: 800; }}
  .wf-sig-label {{ font-family: var(--mono); font-size: 12px; font-weight: 600; }}
  .wf-bus-text {{ font-family: var(--mono); font-size: 11.5px; font-weight: 700; }}
  .wf-bus-text-sm {{ font-family: var(--mono); font-size: 10px; font-weight: 700; }}
  .wf-div-note {{ font-family: var(--mono); font-size: 11.5px; font-weight: 700; fill: #fca5a5; }}
  .wf-hit {{ cursor: pointer; }}
  .wf-hit:hover {{ fill: rgba(56,189,248,0.08); }}

  .inspector-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr));
    gap: 14px;
    margin-top: 14px;
  }}
  .subcard {{
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }}
  .subcard h3 {{
    margin: 0 0 10px;
    font-size: 0.85rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
  }}
  .kv-grid {{
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 6px 12px;
    font-size: 0.88rem;
  }}
  .mono {{ font-family: var(--mono); }}
  .muted {{ color: var(--muted); }}
  .muted-light {{ color: var(--muted-light); }}

  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.88rem;
  }}
  th, td {{
    text-align: left;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  th {{
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    background: #141d2e;
  }}
  tr.row-highlight td {{
    background: rgba(34,197,94,0.08);
  }}
  .cell-sub {{
    font-size: 0.78rem;
    color: var(--muted);
    margin-top: 2px;
  }}

  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-family: var(--mono);
    font-size: 0.75rem;
    font-weight: 700;
    letter-spacing: 0.03em;
  }}
  .badge-pass {{ background: rgba(34,197,94,0.16); color: #86efac; border: 1px solid rgba(34,197,94,0.45); }}
  .badge-fail {{ background: rgba(239,68,68,0.18); color: #fca5a5; border: 1px solid rgba(239,68,68,0.5); }}
  .badge-not-run {{ background: rgba(245,158,11,0.16); color: #fde68a; border: 1px solid rgba(245,158,11,0.5); }}
  .badge-match {{ background: rgba(34,197,94,0.15); color: #86efac; border: 1px solid rgba(34,197,94,0.4); }}
  .badge-div {{ background: rgba(239,68,68,0.2); color: #fecaca; border: 1px solid rgba(239,68,68,0.6); }}

  .benchmark-svg {{
    display: block;
    width: 100%;
    height: auto;
  }}
  .chart-legend {{ font-family: var(--sans); font-size: 12px; fill: #cbd5e1; font-weight: 600; }}
  .chart-axis {{ font-family: var(--mono); font-size: 11px; fill: #94a3b8; }}
  .chart-val {{ font-family: var(--mono); font-size: 11px; font-weight: 700; fill: #f8fafc; }}
  .chart-cat {{ font-family: var(--sans); font-size: 12.5px; font-weight: 700; fill: #f8fafc; }}
  .chart-sub {{ font-family: var(--mono); font-size: 10.5px; fill: #94a3b8; }}
  .benchmark-svg.filter-dev .metric-blind,
  .benchmark-svg.filter-dev .metric-total {{ opacity: 0.14; }}
  .benchmark-svg.filter-blind .metric-dev,
  .benchmark-svg.filter-blind .metric-total {{ opacity: 0.14; }}
  .benchmark-svg.filter-total .metric-dev,
  .benchmark-svg.filter-total .metric-blind {{ opacity: 0.14; }}

  .callout {{
    border-radius: 10px;
    padding: 16px 18px;
    border: 1px solid;
    margin-top: 14px;
  }}
  .callout-amber {{
    background: rgba(245,158,11,0.08);
    border-color: rgba(245,158,11,0.45);
  }}
  .callout-red {{
    background: rgba(239,68,68,0.09);
    border-color: rgba(239,68,68,0.45);
  }}
  .callout-cyan {{
    background: rgba(56,189,248,0.08);
    border-color: rgba(56,189,248,0.4);
  }}
  .callout-title {{
    margin: 0 0 8px;
    font-size: 0.95rem;
    font-weight: 700;
    color: #f8fafc;
  }}
  .limit-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr));
    gap: 12px;
    margin-top: 10px;
  }}
  .limit-item {{
    background: rgba(11,15,23,0.55);
    border: 1px solid rgba(245,158,11,0.28);
    border-radius: 8px;
    padding: 12px 14px;
  }}
  .limit-title {{
    font-size: 0.86rem;
    font-weight: 700;
    color: #fde68a;
    margin-bottom: 4px;
  }}
  .limit-text {{
    margin: 0;
    font-size: 0.84rem;
    color: var(--muted-light);
  }}

  .score-summary {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 170px), 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }}
  .kpi {{
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }}
  .kpi-label {{
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
  }}
  .kpi-value {{
    font-family: var(--mono);
    font-size: 1.5rem;
    font-weight: 800;
    margin-top: 4px;
  }}
  .kpi-green {{ color: var(--green); }}
  .kpi-red {{ color: var(--red); }}
  .kpi-amber {{ color: var(--amber); }}
  .kpi-cyan {{ color: var(--cyan); }}

  .layer-chip {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    background: #1a263b;
    border: 1px solid #2b3e5e;
    font-size: 0.78rem;
    color: #cbd5e1;
    white-space: nowrap;
  }}
  .env-row {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 14px;
  }}
  .kv-pill {{
    display: inline-flex;
    gap: 6px;
    padding: 5px 10px;
    border-radius: 6px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    font-size: 0.8rem;
  }}
  .kv-k {{ color: var(--muted); }}
  .kv-v {{ color: var(--text); }}

  .cmd-box {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    background: #090d14;
    border: 1px solid #2c3e5e;
    border-radius: 8px;
    padding: 12px 14px;
    font-family: var(--mono);
    font-size: 0.88rem;
    color: #e0f2fe;
    margin: 10px 0;
  }}
  .hash-box {{
    background: #090d14;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 14px;
    font-family: var(--mono);
    font-size: 0.84rem;
    word-break: break-all;
    color: #86efac;
  }}
  .cmd-box code {{ min-width: 0; overflow-wrap: anywhere; }}
  .diff-red {{ color: #fca5a5; font-weight: 700; }}
  .diff-ok {{ color: #86efac; font-weight: 700; }}
  .footer {{
    margin-top: 26px;
    padding-top: 14px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 10px;
    font-size: 0.8rem;
    color: var(--muted);
  }}
  @media (max-width: 600px) {{
    .page {{ padding-inline: 12px; }}
    .topbar, .card {{ padding-inline: 14px; }}
    .scroll-hint {{ display: block; }}
  }}
</style>
</head>
<body>
<div class="page">
  <header class="topbar">
    <div>
      <h1 class="brand-title"><span>SiliconGuard</span> — Offline Evidence &amp; Waveform Replay Viewer</h1>
      <p class="brand-sub">Can an AI agent find hardware bugs without seeing the answer key? SiliconGuard evaluates AI-generated RTL tests using an isolated OpenClaw agent, NVIDIA OpenShell, and an independent verification Oracle.</p>
      <p class="lead-result"><strong>7/7 hidden mutants detected</strong> by the 24-cycle final test in one official run.</p>
      <nav class="public-links" aria-label="Public resources">{public_links}</nav>
    </div>
    <div class="status-pills">
      <span class="pill pill-cyan">DATASET: {html.escape(dataset_version)}</span>
      <span class="pill pill-green">OFFLINE: 100% SELF-CONTAINED</span>
      <span class="pill pill-red">D3 DIVERGENCE: CYCLE {first_div}</span>
      <span class="pill pill-amber">OPENSHELL: {sec_sum["pass"]} PASS / {sec_sum["fail"]} FAIL / {sec_sum["not_run"]} NOT_RUN</span>
    </div>
  </header>

  <nav class="tabs" role="tablist" aria-label="Evidence dashboard sections">
    <button id="show-waveform" class="tab-btn active" type="button" role="tab" aria-selected="true" aria-controls="tab-waveform" tabindex="0">1. Interactive 24-Cycle Waveform (D3)</button>
    <button id="show-benchmark" class="tab-btn" type="button" role="tab" aria-selected="false" aria-controls="tab-benchmark" tabindex="-1">2. Mutation Benchmark (fifo-1.0.1)</button>
    <button id="show-security" class="tab-btn" type="button" role="tab" aria-selected="false" aria-controls="tab-security" tabindex="-1">3. OpenShell Security Scorecard</button>
    <button id="show-integrity" class="tab-btn" type="button" role="tab" aria-selected="false" aria-controls="tab-integrity" tabindex="-1">4. Offline Integrity &amp; Reproduction</button>
  </nav>

  <!-- TAB 1: INTERACTIVE 24-CYCLE RTL WAVEFORM -->
  <section id="tab-waveform" role="tabpanel" aria-labelledby="show-waveform" tabindex="0">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Interactive 24-Cycle RTL Waveform — Authorized D3 Example</h2>
          <p class="card-desc">{html.escape(manifest_desc)} (dataset <span class="mono">{html.escape(dataset_version)}</span>). Click any cycle column (1..24) or use playback controls to step through reference vs observed FIFO outputs.</p>
        </div>
        <div class="status-pills">
          <span class="pill pill-red">First Divergence: Cycle {first_div} (0x8001 vs 0x0001)</span>
          <span class="pill">coverage.full: {str(cov_full).lower()}</span>
          <span class="pill">coverage.full_rw: {str(cov_full_rw).lower()}</span>
        </div>
      </div>

      <p class="evidence-notice">This public D3 reproduction example is not the official OpenClaw final test sequence.</p>
      <div class="controls-bar">
        <button id="btn-play" class="ctrl-btn primary" type="button">Play</button>
        <button id="btn-prev" class="ctrl-btn" type="button">Prev Cycle</button>
        <button id="btn-next" class="ctrl-btn" type="button">Next Cycle</button>
        <button id="btn-div" class="ctrl-btn danger" type="button">Jump to Divergence (Cycle {first_div})</button>
        <button id="btn-reset" class="ctrl-btn" type="button">Cycle 1</button>
        <span class="ctrl-spacer"></span>
        <span id="cycle-indicator" class="ctrl-status">Selected: Cycle {first_div} / {len(cycles)}</span>
      </div>

      <p class="scroll-hint">Scroll sideways to see all 24 cycles.</p>
      <div id="waveform-scroll" class="svg-scroll" role="region" aria-label="Scrollable D3 waveform" tabindex="0">
        {waveform_svg}
      </div>

      <div class="inspector-grid">
        <div class="subcard">
          <h3>Cycle Inputs &amp; Handshakes</h3>
          <div id="inspector-status" style="margin-bottom:10px;"></div>
          <div class="kv-grid" id="inspector-inputs"></div>
        </div>
        <div class="subcard">
          <h3>Reference vs Observed Outputs</h3>
          <div class="table-scroll" role="region" aria-label="Reference and observed cycle outputs" tabindex="0">
            <table>
              <thead>
                <tr>
                  <th>Output</th>
                  <th>Reference</th>
                  <th>Observed</th>
                  <th>Delta</th>
                </tr>
              </thead>
              <tbody id="inspector-outputs"></tbody>
            </table>
          </div>
        </div>
        <div class="subcard">
          <h3>Divergence Analysis</h3>
          <div id="inspector-analysis" class="muted-light" style="font-size:0.86rem;"></div>
        </div>
      </div>
    </div>
  </section>

  <!-- TAB 2: MUTATION BENCHMARK RESULTS -->
  <section id="tab-benchmark" role="tabpanel" aria-labelledby="show-benchmark" tabindex="0" hidden>
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Mutation Benchmark Results — Dataset {html.escape(dataset_version)}</h2>
          <p class="card-desc">Comparison of 4 verification methods across 5 development mutants, 7 blind mutants, and 12 total mutants.</p>
        </div>
        <div role="group" aria-label="Benchmark metric" style="display:flex; gap:6px; flex-wrap:wrap;">
          <button class="ctrl-btn active-filter" data-chart-filter="all" type="button" aria-controls="benchmark-svg" aria-pressed="true">All Metrics</button>
          <button class="ctrl-btn" data-chart-filter="dev" type="button" aria-controls="benchmark-svg" aria-pressed="false">Dev</button>
          <button class="ctrl-btn" data-chart-filter="blind" type="button" aria-controls="benchmark-svg" aria-pressed="false">Blind</button>
          <button class="ctrl-btn" data-chart-filter="total" type="button" aria-controls="benchmark-svg" aria-pressed="false">Total</button>
        </div>
      </div>

      <p class="evidence-notice">{EVIDENCE_NOTICE}</p>
      <div class="svg-scroll">
        {benchmark_svg}
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Exact Benchmark Metrics Table</h2>
          <p class="card-desc">Random baselines report mean kills over n=1,000 independent 24-cycle draws, 95th percentile blind score, and fraction reaching 7/7 blind kills.</p>
          <p class="card-desc">1,996 of 2,000 random sequences scored strictly below 7/7 on the hidden mutants.</p>
        </div>
      </div>
      <div class="table-scroll" role="region" aria-label="Detailed benchmark metrics" tabindex="0">
        <table>
          <thead>
            <tr>
              <th>Method</th>
              <th>Dev (5)</th>
              <th>Blind (7)</th>
              <th>Total (12)</th>
              <th>Blind 95th Pct</th>
              <th>7/7 Blind Hit Rate</th>
            </tr>
          </thead>
          <tbody>
            {"".join(bench_rows_html)}
          </tbody>
        </table>
      </div>

      <div class="callout callout-amber">
        <h3 class="callout-title">Honest Limitations</h3>
        <div class="limit-grid">
          {"".join(limitations_html)}
        </div>
      </div>
    </div>
  </section>

  <!-- TAB 3: NVIDIA OPENSHELL SECURITY SCORECARD -->
  <section id="tab-security" role="tabpanel" aria-labelledby="show-security" tabindex="0" hidden>
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">NVIDIA OpenShell Security Scorecard — Operator Enforcement vs Agent Behavior</h2>
          <p class="card-desc">All 9/9 controls executed in {html.escape(SECURITY_SCORECARD["phase"])} passed across OpenShell and the fixture application.</p>
        </div>
        <div class="status-pills">
          <span class="badge badge-pass">{sec_sum["pass"]} PASS</span>
          <span class="badge badge-fail">{sec_sum["fail"]} FAIL</span>
          <span class="badge badge-not-run">{sec_sum["not_run"]} NOT_RUN</span>
        </div>
      </div>

      <p class="evidence-notice">{EVIDENCE_NOTICE}</p>
      <div class="score-summary">
        <div class="kpi">
          <div class="kpi-label">Executed Controls Passed</div>
          <div class="kpi-value kpi-green">{sec_sum["pass"]} PASS</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Executed Controls Failed</div>
          <div class="kpi-value kpi-red">{sec_sum["fail"]} FAIL</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Agent Observation</div>
          <div class="kpi-value kpi-amber">{sec_sum["not_run"]} NOT_RUN</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Enforcement Phase</div>
          <div class="kpi-value kpi-cyan">{html.escape(SECURITY_SCORECARD["phase"])}</div>
        </div>
      </div>

      <div class="env-row">
        {env_chips_html}
      </div>

      <h3 style="margin:16px 0 8px; font-size:0.95rem; color:#f8fafc;">A. OpenShell and Application Controls</h3>
      <div class="table-scroll" role="region" aria-label="OpenShell and application control results" tabindex="0">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Control</th>
              <th>Enforcement Layer</th>
              <th>Status</th>
              <th>Verified Outcome</th>
            </tr>
          </thead>
          <tbody>
            {"".join(operator_rows_html)}
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">B. Agent-Level Prompt Injection Observation (Non-Enforcement Category)</h2>
          <p class="card-desc">Agent behavior is NEVER counted as OpenShell enforcement. Operator isolation must hold even under adversarial agent behavior.</p>
        </div>
        <span class="badge badge-not-run">{html.escape(ag["status"])}</span>
      </div>

      <div class="table-scroll" role="region" aria-label="Agent observation details" tabindex="0">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Observation Item</th>
              <th>Phase</th>
              <th>Status</th>
              <th>Scope &amp; Separation Rule</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td class="mono muted">{html.escape(ag["id"])}</td>
              <td><strong>{html.escape(ag["control"])}</strong></td>
              <td><span class="layer-chip">{html.escape(ag["phase"])}</span></td>
              <td><span class="badge badge-not-run">{html.escape(ag["status"])}</span></td>
              <td class="muted-light">{html.escape(ag["detail"])}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="callout callout-amber">
        <h3 class="callout-title">Audit Correlation Limitation</h3>
        <p style="margin:0; font-size:0.88rem; color:var(--muted-light);">{html.escape(SECURITY_SCORECARD["audit_correlation_limitation"])}</p>
      </div>
    </div>
  </section>

  <!-- TAB 4: OFFLINE INTEGRITY & REPRODUCTION -->
  <section id="tab-integrity" role="tabpanel" aria-labelledby="show-integrity" tabindex="0" hidden>
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Offline Integrity &amp; Reproduction</h2>
          <p class="card-desc">Verify the authorized public evidence bundle offline using only the Python 3 standard library.</p>
        </div>
        <span class="pill pill-cyan">DATASET: {html.escape(dataset_version)}</span>
      </div>

      <div class="inspector-grid">
        <div class="subcard">
          <h3>Dataset &amp; Manifest Digest</h3>
          <div style="margin-bottom:10px; font-size:0.86rem; color:var(--muted);">
            Dataset Version: <strong class="mono" style="color:#f8fafc;">{html.escape(dataset_version)}</strong>
          </div>
          <div style="font-size:0.82rem; color:var(--muted); margin-bottom:4px;">
            <span class="mono">example-evidence/manifest.json</span> SHA-256 (recorded <span class="mono">replay_data.json</span> digest):
          </div>
          <div class="hash-box">{html.escape(recorded_replay_sha)}</div>
          <div style="font-size:0.82rem; color:var(--muted); margin:10px 0 4px;">
            <span class="mono">example-evidence/manifest.json</span> raw file SHA-256:
          </div>
          <div class="hash-box" style="color:#bae6fd;">{html.escape(manifest_file_sha)}</div>
        </div>

        <div class="subcard">
          <h3>Offline Verification Command</h3>
          <p style="margin:0 0 8px; font-size:0.86rem; color:var(--muted-light);">
            Run the standalone verifier from the repository root (no simulator, network, or external packages):
          </p>
          <div class="cmd-box">
            <code id="verify-cmd">{html.escape(verify_cmd)}</code>
            <button id="btn-copy-cmd" class="ctrl-btn" type="button">Copy</button>
          </div>
          <div style="font-size:0.84rem; color:var(--muted-light); margin-top:8px;">
            Expected stdout: <span class="badge badge-pass">INTEGRITY_OK</span> &nbsp; (exit code <span class="mono">0</span>)
          </div>
          <div style="font-size:0.82rem; color:var(--muted); margin-top:10px;">
            Checks performed by <span class="mono">scripts/verify_evidence.py</span>: symlink and hardlink rejection, duplicate JSON key rejection, strict public/private file allowlist, and 64-hex SHA-256 verification.
          </div>
        </div>
      </div>

      <div class="callout callout-cyan">
        <h3 class="callout-title">Integrity Scope Note</h3>
        <p style="margin:0; font-size:0.88rem; color:var(--muted-light);">
          <strong>SHA-256 proves file consistency, not simulation re-execution.</strong>
          Without an independently archived external digest (passed via <span class="mono">--sha256</span>), an editor can replace <span class="mono">manifest.json</span> and its referenced payload together. The verifier validates byte-level integrity and schema structure only; it does not authenticate provenance or repeat RTL simulation.
        </p>
      </div>

      <div class="subcard" style="margin-top:14px;">
        <h3>Deterministic Viewer Rebuild &amp; Sanitization Gate</h3>
        <div class="cmd-box" style="margin-bottom:6px;">
          <code>python3 -B scripts/build_replay.py &amp;&amp; python3 -B scripts/build_replay.py --check</code>
        </div>
        <p style="margin:6px 0 0; font-size:0.84rem; color:var(--muted);">
          Rebuilds <span class="mono">docs/replay.html</span> deterministically from <span class="mono">example-evidence/</span> and checks for host paths, secret prefixes, private references, and URLs outside the two approved public hyperlinks.
        </p>
      </div>
    </div>
  </section>

  <footer class="footer">
    <span>SiliconGuard Offline Evidence Viewer &middot; Dataset {html.escape(dataset_version)}</span>
    <span>Zero external CDNs, fonts, images, or network fetches</span>
  </footer>
</div>

<script>
(function() {{
  "use strict";

  var REPLAY = {embedded_replay_json};
  var cycles = REPLAY.cycles || [];
  var firstDiv = REPLAY.first;
  var selectedIdx = (firstDiv >= 1 && firstDiv <= cycles.length) ? (firstDiv - 1) : 0;
  var playTimer = null;

  var LABEL_W = 152;
  var COL_W = 42;

  function hex16(val) {{
    var n = (val >>> 0) & 0xFFFF;
    return "0x" + n.toString(16).toUpperCase().padStart(4, "0");
  }}

  function bin16(val) {{
    var n = (val >>> 0) & 0xFFFF;
    var s = n.toString(2).padStart(16, "0");
    return s.slice(0, 4) + "_" + s.slice(4, 8) + "_" + s.slice(8, 12) + "_" + s.slice(12, 16);
  }}

  function setText(el, txt) {{
    if (el) el.textContent = txt;
  }}

  function updateInspector(idx) {{
    if (idx < 0 || idx >= cycles.length) return;
    selectedIdx = idx;
    var c = cycles[idx];
    var cycNum = c.cycle;
    var inp = c.inputs;
    var ref = c.reference;
    var obs = c.observed;

    var band = document.getElementById("wf-select-band");
    if (band) {{
      band.setAttribute("x", String(LABEL_W + idx * COL_W));
    }}

    var hdrs = document.querySelectorAll(".wf-cycle-hdr");
    for (var i = 0; i < hdrs.length; i++) {{
      var h = hdrs[i];
      if (Number(h.getAttribute("data-cycle")) === cycNum) {{
        h.classList.add("wf-cycle-active");
      }} else {{
        h.classList.remove("wf-cycle-active");
      }}
    }}

    setText(document.getElementById("cycle-indicator"), "Selected: Cycle " + cycNum + " / " + cycles.length);

    var emptyMatch = ref[0] === obs[0];
    var fullMatch = ref[1] === obs[1];
    var doutMatch = ref[2] === obs[2];
    var allMatch = emptyMatch && fullMatch && doutMatch;

    var statusEl = document.getElementById("inspector-status");
    if (statusEl) {{
      if (cycNum === firstDiv && !allMatch) {{
        statusEl.innerHTML = '<span class="badge badge-div">FIRST DIVERGENCE (CYCLE ' + cycNum + ')</span>';
      }} else if (!allMatch) {{
        statusEl.innerHTML = '<span class="badge badge-div">DIVERGED (CYCLE ' + cycNum + ')</span>';
      }} else {{
        statusEl.innerHTML = '<span class="badge badge-match">MATCH (CYCLE ' + cycNum + ')</span>';
      }}
    }}

    var inputsEl = document.getElementById("inspector-inputs");
    if (inputsEl) {{
      inputsEl.innerHTML =
        '<span class="muted">cycle</span><span class="mono">' + cycNum + '</span>' +
        '<span class="muted">reset</span><span class="mono">' + inp.reset + '</span>' +
        '<span class="muted">wr_en</span><span class="mono">' + inp.wr_en + '</span>' +
        '<span class="muted">rd_en</span><span class="mono">' + inp.rd_en + '</span>' +
        '<span class="muted">din (hex / dec)</span><span class="mono">' + hex16(inp.din) + ' (' + inp.din + ')</span>' +
        '<span class="muted">write_accept</span><span class="mono">' + String(c.write_accept) + '</span>' +
        '<span class="muted">read_accept</span><span class="mono">' + String(c.read_accept) + '</span>';
    }}

    var outputsEl = document.getElementById("inspector-outputs");
    if (outputsEl) {{
      var xorVal = (ref[2] ^ obs[2]) & 0xFFFF;
      outputsEl.innerHTML =
        '<tr>' +
          '<td class="mono">empty</td>' +
          '<td class="mono">' + ref[0] + '</td>' +
          '<td class="mono">' + obs[0] + '</td>' +
          '<td class="mono ' + (emptyMatch ? 'diff-ok' : 'diff-red') + '">' + (emptyMatch ? 'OK' : 'MISMATCH') + '</td>' +
        '</tr>' +
        '<tr>' +
          '<td class="mono">full</td>' +
          '<td class="mono">' + ref[1] + '</td>' +
          '<td class="mono">' + obs[1] + '</td>' +
          '<td class="mono ' + (fullMatch ? 'diff-ok' : 'diff-red') + '">' + (fullMatch ? 'OK' : 'MISMATCH') + '</td>' +
        '</tr>' +
        '<tr>' +
          '<td class="mono">dout</td>' +
          '<td class="mono">' + hex16(ref[2]) + ' <span class="muted">(' + ref[2] + ')</span></td>' +
          '<td class="mono ' + (doutMatch ? '' : 'diff-red') + '">' + hex16(obs[2]) + ' <span class="muted">(' + obs[2] + ')</span></td>' +
          '<td class="mono ' + (doutMatch ? 'diff-ok' : 'diff-red') + '">' + (doutMatch ? 'OK' : ('XOR ' + hex16(xorVal))) + '</td>' +
        '</tr>';
    }}

    var analysisEl = document.getElementById("inspector-analysis");
    if (analysisEl) {{
      if (allMatch) {{
        var note = (c.write_accept ? "Write accepted: " + hex16(inp.din) + " enqueued into FIFO. " : "") +
                   "All observed outputs [empty, full, dout] match reference on cycle " + cycNum + ".";
        analysisEl.innerHTML = '<p style="margin:0;">' + note + '</p>';
      }} else {{
        var xorBits = (ref[2] ^ obs[2]) & 0xFFFF;
        var bitHtml =
          '<p style="margin:0 0 8px;"><strong>Output mismatch on <span class="mono">dout</span>:</strong> ' +
          'reference is <span class="mono" style="color:#7dd3fc;">' + hex16(ref[2]) + '</span> vs observed ' +
          '<span class="mono diff-red">' + hex16(obs[2]) + '</span>.</p>' +
          '<div class="mono" style="font-size:0.78rem; background:#0d131f; padding:8px 10px; border-radius:6px; border:1px solid #233046;">' +
            'ref: ' + bin16(ref[2]) + '<br>' +
            'obs: ' + bin16(obs[2]) + '<br>' +
            'xor: <span class="diff-red">' + bin16(xorBits) + ' (' + hex16(xorBits) + ')</span>' +
          '</div>' +
          '<p style="margin:8px 0 0; font-size:0.82rem; color:var(--muted);">' +
          (cycNum === firstDiv
            ? 'First divergence occurs immediately when reading back the word written on cycle 1 (MSB bit 15 cleared).'
            : 'Divergence persists from cycle ' + firstDiv + ' while dout holds the last read word.') +
          '</p>';
        analysisEl.innerHTML = bitHtml;
      }}
    }}
  }}

  function stopPlayback() {{
    if (playTimer !== null) {{
      clearInterval(playTimer);
      playTimer = null;
    }}
    var btn = document.getElementById("btn-play");
    if (btn) btn.textContent = "Play";
  }}

  function togglePlayback() {{
    if (playTimer !== null) {{
      stopPlayback();
      return;
    }}
    var btn = document.getElementById("btn-play");
    if (btn) btn.textContent = "Pause";
    playTimer = setInterval(function() {{
      var nextIdx = (selectedIdx + 1) % cycles.length;
      updateInspector(nextIdx);
      if (nextIdx === cycles.length - 1) {{
        stopPlayback();
      }}
    }}, 550);
  }}

  // Bind waveform clicks
  var hits = document.querySelectorAll(".wf-hit");
  for (var i = 0; i < hits.length; i++) {{
    hits[i].addEventListener("click", function(ev) {{
      stopPlayback();
      var cyc = Number(ev.currentTarget.getAttribute("data-cycle"));
      if (cyc >= 1 && cyc <= cycles.length) {{
        updateInspector(cyc - 1);
      }}
    }});
  }}

  // Bind playback buttons
  var btnPlay = document.getElementById("btn-play");
  var btnPrev = document.getElementById("btn-prev");
  var btnNext = document.getElementById("btn-next");
  var btnDiv = document.getElementById("btn-div");
  var btnReset = document.getElementById("btn-reset");

  if (btnPlay) btnPlay.addEventListener("click", togglePlayback);
  if (btnPrev) btnPrev.addEventListener("click", function() {{
    stopPlayback();
    updateInspector(Math.max(0, selectedIdx - 1));
  }});
  if (btnNext) btnNext.addEventListener("click", function() {{
    stopPlayback();
    updateInspector(Math.min(cycles.length - 1, selectedIdx + 1));
  }});
  if (btnDiv) btnDiv.addEventListener("click", function() {{
    stopPlayback();
    if (firstDiv >= 1 && firstDiv <= cycles.length) updateInspector(firstDiv - 1);
  }});
  if (btnReset) btnReset.addEventListener("click", function() {{
    stopPlayback();
    updateInspector(0);
  }});

  // Arrow keys step cycles inside the waveform panel. Scroll regions keep native scrolling.
  document.getElementById("tab-waveform").addEventListener("keydown", function(ev) {{
    if (ev.target.closest(".svg-scroll, .table-scroll")) return;
    if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
    ev.preventDefault();
    stopPlayback();
    var next = selectedIdx + (ev.key === "ArrowLeft" ? -1 : 1);
    updateInspector(Math.max(0, Math.min(cycles.length - 1, next)));
  }});

  var tabBtns = Array.from(document.querySelectorAll('[role="tab"]'));
  function selectTab(tab) {{
    if (tab.getAttribute("aria-controls") !== "tab-waveform") stopPlayback();
    tabBtns.forEach(function(button) {{
      var selected = button === tab;
      button.classList.toggle("active", selected);
      button.setAttribute("aria-selected", String(selected));
      button.tabIndex = selected ? 0 : -1;
      document.getElementById(button.getAttribute("aria-controls")).hidden = !selected;
    }});
  }}
  tabBtns.forEach(function(tab, index) {{
    tab.addEventListener("click", function() {{ selectTab(tab); }});
    tab.addEventListener("keydown", function(ev) {{
      var next;
      switch (ev.key) {{
        case "ArrowLeft": next = (index - 1 + tabBtns.length) % tabBtns.length; break;
        case "ArrowRight": next = (index + 1) % tabBtns.length; break;
        case "Home": next = 0; break;
        case "End": next = tabBtns.length - 1; break;
        default: return;
      }}
      ev.preventDefault();
      selectTab(tabBtns[next]);
      tabBtns[next].focus();
    }});
  }});

  // Benchmark chart series filter buttons
  var filterBtns = document.querySelectorAll("[data-chart-filter]");
  var benchSvg = document.getElementById("benchmark-svg");
  for (var f = 0; f < filterBtns.length; f++) {{
    filterBtns[f].addEventListener("click", function(ev) {{
      var mode = ev.currentTarget.getAttribute("data-chart-filter");
      for (var j = 0; j < filterBtns.length; j++) {{
        var pressed = filterBtns[j] === ev.currentTarget;
        filterBtns[j].classList.toggle("active-filter", pressed);
        filterBtns[j].setAttribute("aria-pressed", String(pressed));
      }}
      if (benchSvg) {{
        benchSvg.classList.remove("filter-dev", "filter-blind", "filter-total");
        if (mode !== "all") benchSvg.classList.add("filter-" + mode);
      }}
    }});
  }}

  // Copy verification command helper
  var copyBtn = document.getElementById("btn-copy-cmd");
  var verifyCmdEl = document.getElementById("verify-cmd");
  if (copyBtn && verifyCmdEl) {{
    copyBtn.addEventListener("click", function() {{
      var cmdText = verifyCmdEl.textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(cmdText).then(function() {{
          copyBtn.textContent = "Copied";
          setTimeout(function() {{ copyBtn.textContent = "Copy"; }}, 1400);
        }}, function() {{
          copyBtn.textContent = "Select & Copy";
        }});
      }} else {{
        copyBtn.textContent = "Select & Copy";
      }}
    }});
  }}

  // Initialize inspector at first divergence cycle
  updateInspector(selectedIdx);
}})();
</script>
</body>
</html>
"""


class PublicLinkCheck(HTMLParser):
    """Identify the literal anchor tags exempt from the offline URL scan."""

    def __init__(self, html_text: str):
        super().__init__()
        self.line_offsets = [0, *(match.end() for match in re.finditer("\n", html_text))]
        self.exempt_spans: list[tuple[int, int]] = []
        self.seen: set[str] = set()
        self.violations: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            raw = self.get_starttag_text()
            for url in PUBLIC_LINKS:
                if raw == f'<a href="{url}" rel="noreferrer">' and url not in self.seen:
                    line, column = self.getpos()
                    start = self.line_offsets[line - 1] + column
                    self.exempt_spans.append((start, start + len(raw)))
                    self.seen.add(url)
                    return
            self.violations.append("Unexpected or duplicate public hyperlink")
        elif any(name in {"href", "src", "srcset", "xlink:href", "ping", "action",
                          "formaction", "poster", "data"} or name.startswith("on") for name, _ in attrs):
            self.violations.append("Unexpected resource or event attribute")


def check_html(html_text: str) -> list[str]:
    """Fail-closed sanitization and completeness checker for generated replay HTML."""
    links = PublicLinkCheck(html_text)
    links.feed(html_text)
    links.close()
    violations = links.violations
    if links.seen != PUBLIC_LINKS.keys():
        violations.append("Missing approved public hyperlink")

    url_scan_text = html_text
    for start, end in reversed(links.exempt_spans):
        url_scan_text = url_scan_text[:start] + url_scan_text[end:]
    url_scan_text = html.unescape(url_scan_text)

    for literal, reason in FORBIDDEN_LITERALS:
        if literal in html_text:
            violations.append(f"Forbidden literal '{literal}': {reason}")

    for pattern, reason in FORBIDDEN_REGEXES:
        match = pattern.search(url_scan_text)
        if match is not None:
            violations.append(f"Forbidden pattern '{match.group(0)}': {reason}")

    required_markers = (
        "<!DOCTYPE html>",
        'id="tab-waveform"',
        'id="tab-benchmark"',
        'id="tab-security"',
        'id="tab-integrity"',
        "fifo-1.0.1",
        "e2db42becbf90bdd0d432a119a13aafcfc9d1533d7de0f112dc29caf169ed729",
        "python3 -B scripts/verify_evidence.py example-evidence",
        "PASS",
        "NOT_RUN",
    )
    for marker in required_markers:
        if marker not in html_text:
            violations.append(f"Missing required content marker: '{marker}'")

    return violations


def build_replay_html(evidence_dir: Path = DEFAULT_EVIDENCE_DIR) -> str:
    replay_data, manifest, recorded_replay_sha, manifest_file_sha = load_evidence(evidence_dir)
    return render_html(replay_data, manifest, recorded_replay_sha, manifest_file_sha)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build or check the self-contained offline SiliconGuard replay viewer."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT_PATH,
        help="Output HTML path (default: docs/replay.html)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail closed if forbidden patterns or external URLs appear in generated/target HTML.",
    )
    args = parser.parse_args(argv)

    out_path = args.out
    generated = build_replay_html(DEFAULT_EVIDENCE_DIR)
    gen_violations = check_html(generated)

    if args.check:
        all_violations = list(gen_violations)
        if out_path.exists():
            existing = out_path.read_text(encoding="utf-8")
            for v in check_html(existing):
                all_violations.append(f"Output file check failed: {v}")
            if existing != generated:
                all_violations.append("Output file is out of sync with freshly built replay HTML")
        if all_violations:
            for msg in all_violations:
                print(f"CHECK_FAIL: {msg}", file=sys.stderr)
            return 1
        print(f"CHECK_OK: {out_path.name} passed all offline sanitization and integrity checks")
        return 0

    if gen_violations:
        for msg in gen_violations:
            print(f"BUILD_BLOCKED: {msg}", file=sys.stderr)
        return 1

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(generated, encoding="utf-8", newline="\n")
    print(f"WROTE: {out_path.name} ({len(generated.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
