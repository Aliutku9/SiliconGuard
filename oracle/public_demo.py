"""Reproduce the published 24-cycle D3 example with Icarus and the FIFO model."""

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

from oracle.core import model, validate
from scripts.verify_evidence import verify

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "example-evidence"
HARNESS = ROOT / "harness" / "fifo_tb.sv"
TRACE_LINE = re.compile(rb"0 (\d+) ([01]) ([01]) ([0-9a-f]{4})")


def parse_trace(raw, cycles):
    lines = raw.splitlines()
    if len(lines) != cycles or not raw.endswith(b"\n"):
        raise ValueError("Invalid simulator trace length")
    trace = []
    for cycle, line in enumerate(lines, 1):
        match = TRACE_LINE.fullmatch(line)
        if not match or int(match[1]) != cycle:
            raise ValueError(f"Invalid simulator trace at cycle {cycle}")
        trace.append((int(match[2]), int(match[3]), int(match[4], 16)))
    return trace


def run_simulator(args, workdir, timeout):
    try:
        return subprocess.run(args, cwd=workdir, capture_output=True,
                              check=True, timeout=timeout).stdout
    except FileNotFoundError as exc:
        raise RuntimeError(f"{args[0]} is required on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{args[0]} timed out") from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"{args[0]} exited with status {exc.returncode}") from exc


def reproduce():
    if verify(EVIDENCE) != "INTEGRITY_OK":
        raise ValueError("Public evidence manifest verification failed")
    stored_bytes = (EVIDENCE / "replay_data.json").read_bytes()
    stored = json.loads(stored_bytes)
    vectors = validate(json.dumps({
        "vectors": [row["inputs"] for row in stored["cycles"]],
        "rationale": "Public D3 replay",
    }).encode("utf-8"))
    reference = list(model(vectors))
    traces = {}
    with tempfile.TemporaryDirectory(prefix="siliconguard-d3-") as workdir:
        payload = "".join("{reset} {wr_en} {rd_en} {din:04x}\n".format(**row)
                          for row in vectors)
        (Path(workdir) / "input.txt").write_text(payload, encoding="ascii", newline="\n")
        for name in ("fifo", "fifo_d3"):
            program = name + ".vvp"
            rtl = ROOT / "rtl" / (name + ".v")
            run_simulator(["iverilog", "-g2012", "-s", "fifo_tb", "-o", program,
                           str(rtl), str(HARNESS)], workdir, 10)
            output = run_simulator(["vvp", program, "+count=1"], workdir, 40)
            traces[name] = parse_trace(output, len(vectors))

    rows = []
    first = None
    full = full_rw = previous_full = False
    for cycle, (inputs, (expected, (write, read)), gold, observed) in enumerate(
        zip(vectors, reference, traces["fifo"], traces["fifo_d3"], strict=True), 1
    ):
        if gold != expected:
            raise ValueError(f"Golden RTL differs from the independent model at cycle {cycle}")
        if first is None and observed != expected:
            first = cycle
        full_rw |= bool(previous_full and not inputs["reset"]
                        and inputs["wr_en"] and inputs["rd_en"])
        previous_full = bool(expected[1])
        full |= previous_full
        rows.append(dict(cycle=cycle, inputs=inputs, reference=list(expected),
                         observed=list(observed), write_accept=write, read_accept=read))

    if first is None:
        raise ValueError("D3 did not diverge from the independent model")
    reproduced = dict(cycles=rows, first=first, coverage=dict(full=full, full_rw=full_rw))
    output = json.dumps(reproduced, indent=2, sort_keys=True) + "\n"
    if output.encode("utf-8") != stored_bytes:
        raise ValueError("Reproduced D3 evidence differs from the public example")
    return output, first


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit the verified replay JSON")
    args = parser.parse_args()
    try:
        output, first = reproduce()
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(1, f"PUBLIC_D3_FAIL: {exc}\n")
    if args.json:
        print(output, end="")
    else:
        print(f"PUBLIC_D3_PASS: 24 golden cycles match the Oracle; "
              f"D3 first diverges at cycle {first}; replay matches the public evidence")


if __name__ == "__main__":
    main()
