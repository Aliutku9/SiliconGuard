# SiliconGuard

SiliconGuard is a host-controlled hardware verification benchmark and sandboxed
evaluation harness for synchronous FIFO RTL mutation testing under NVIDIA
OpenShell containment. Through Phase 7, it combines an independent FIFO
contract and mutation evaluator (Phases 3–4), a sealed autonomous agent run
(Phase 5C), an OpenShell and application security scorecard (Phase 6B), and
a self-contained offline evidence and waveform replay viewer (Phase 7).

## Summary of Results (Through Phase 7)

### Official Sealed Phase 5C Run (`fifo-1.0.1`)

- **Agent stack:** OpenClaw `2026.12.16`, `openai/gpt-6.2-sol` (medium reasoning)
- **Score:** **7/7 blind mutants (100.00%)**, **4/5 dev mutants (80.00%)**, **11/12 total (91.67%)**
- **Measured run:** **104.364 s** wall time, **8** model round trips, **13** tool records, **0** reported tool errors
- **Blind-score comparison (`fifo-1.0.1`, 24-cycle suites):** 1,996 of 2,000 random suites (99.8%) scored below 7/7 on the blind set. Two of 1,000 draws in each random group reached 7/7.

| Method | Dev (5) | Blind (7) | Total (12) | Notes |
| --- | --- | --- | --- | --- |
| Fixed Baseline | 3/5 (60.00%) | 3/7 (42.86%) | 6/12 (50.00%) | 1 deterministic 24-cycle vector |
| Balanced Random | 2.945/5 (58.90%) | 3.340/7 (47.71%) | 6.285/12 (52.38%) | n=1,000 draws; 95th pct 5/7; 0.2% hit 7/7 |
| Write-Heavy Random | 3.933/5 (78.66%) | 3.713/7 (53.04%) | 7.646/12 (63.72%) | n=1,000 draws; 95th pct 5/7; 0.2% hit 7/7 |
| **OpenClaw (GPT-6.2 Sol)** | **4/5 (80.00%)** | **7/7 (100.00%)** | **11/12 (91.67%)** | 1 official run, 104.364 s |

### Phase 6B Security Scorecard

- **Result:** **9/9 executed controls passed**, with one agent observation marked **`NOT_RUN`**.
- Seven checks passed across filesystem, network, and provider controls. They covered reference write protection, host evaluator-file isolation, L7 path and method restrictions, binary pinning, destination port restriction, and credential confidentiality. The application checks for bearer revocation and budget persistence also passed.
- **Phase 6C closed** after the bootstrap turn completed. Bootstrap verification is **`UNKNOWN`**, and the agent-level prompt injection observation is **`NOT_RUN`**.

### Phase 7 Offline Evidence & Waveform Replay Viewer

- `docs/replay.html` is a single, 100% self-contained offline dashboard (inline CSS, vanilla JS, and inline SVG; zero external CDNs, fonts, images, or network fetches) featuring:
  1. Interactive 24-cycle RTL waveform for the authorized D3 example (highlighting the first divergence at cycle 2: `0x8001` vs `0x0001`).
  2. Mutation benchmark chart and metrics table with Honest Limitations.
  3. NVIDIA OpenShell security scorecard separating operator enforcement from agent behavior.
  4. Offline integrity and reproduction instructions.

## Offline Verification Commands

The evidence, replay and publication checks use only the Python 3 standard
library (no Docker, network, OpenClaw, or OpenShell required):

```sh
python3 -B scripts/verify_evidence.py example-evidence
python3 -B scripts/build_replay.py --check
python3 -B scripts/check_public_release.py
python3 -B -m unittest tests.test_public_release tests.test_replay tests.test_evidence tests.test_public_demo -v
```

Add `--sha256 HEX` to `verify_evidence.py` to check a separately retained
manifest digest. SHA-256 validates file consistency only; it does not repeat
RTL simulation or prove provenance without an external digest.

## Run the public D3 simulation

For portable reproduction, install Icarus Verilog 12.0 independently,
put `iverilog` and `vvp` on `PATH`, and run from the checkout root
with Python 3.10 or newer.

```sh
python3 -B -m oracle.public_demo
```

The operator verified the Docker route using the locally pinned
`siliconguard-smoke:0.1` image in WSL. With Icarus Verilog and VVP 12.0, all
24 golden cycles matched the Python Oracle, D3 first diverged at cycle 2
(`0x8001` versus `0x0001`), and the regenerated replay matched the published
evidence byte for byte. The [verified Docker command](docs/reproduce-d3.md#reproduction-with-the-locally-pinned-docker-image)
requires the exact image to be present in the local daemon.

The full scoring run uses a separate evaluator and data. The
[reproduction guide](docs/reproduce-d3.md) also covers the optional sandbox
templates.

## Honest Limitations

- **Single official run:** The Phase 5C score comes from **1 official run** (104.364 s). Generalization across seeds and designs remains unmeasured.
- **Unequal evaluation budget:** OpenClaw used **96 total evaluation cycles** across 3 development feedback rounds plus 1 final submission, rather than a single 24-cycle draw budget like each random baseline sample.
- **Missed dev mutant (`D5`):** While all 7 blind mutants were killed, 1 development mutant (`D5`) was missed (`4/5` dev, `11/12` total).
- **Local HTTP transport without TLS:** The sealed prototype used authenticated plaintext HTTP on a trusted, single-user local WSL bridge. The transport provided neither TLS confidentiality nor cryptographic replay protection. The approved scope was the single-user prototype.
- **Audit correlation limit:** Without a shared request ID propagated between OpenShell L7 supervisor logs and host HTTP services, audit events are correlated by time window, sandbox ID, policy hash, and HTTP method/path.

## Public Documentation & Files

- [Offline Replay Viewer](docs/replay.html) — self-contained 4-tab judge dashboard.
- [FIFO Contract](docs/fifo-contract.md) — observable FIFO behavior and API contract.
- [Threat Model](docs/threat-model.md) — evaluator boundary, local controls, and release gates.
- [OpenShell Feedback](docs/openshell-feedback.md) — operational findings and survey summary.
- `example-evidence/` — authorized public D3 replay example and manifest.
- `scripts/verify_evidence.py`, `scripts/build_replay.py`, `scripts/check_public_release.py` — standalone offline verifier, viewer builder, and public release sanitization gate.
- `tests/test_evidence.py`, `tests/test_replay.py`, `tests/test_public_release.py` — offline unit tests.
- `LICENSE` — MIT License.
