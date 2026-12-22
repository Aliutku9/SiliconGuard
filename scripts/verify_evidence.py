"""Offline file integrity only. No simulator, network or project imports."""
import argparse
import hashlib
import json
import re
from pathlib import Path

PUBLIC = {"replay_data.json"}
PRIVATE = PUBLIC | {"summary.json", "lock.json", "witnesses.json", "baseline.json",
                    "balanced.json", "write_heavy.json", "security.json", "fifo_tb.sv",
                    "gold.v"} | {f"{prefix}{i}.v" for prefix,n in (("D",5),("H",7)) for i in range(1,n+1)}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate key")
    return obj


def verify(root, external=None):
    try:
        if root.is_symlink() or any(parent.is_symlink() for parent in root.parents):
            return "MISMATCH"
        paths = list(root.iterdir())
        if any(p.is_symlink() or not p.is_file() or p.stat().st_nlink != 1 for p in paths):
            return "MISMATCH"
        raw = (root/"manifest.json").read_bytes()
        if external is not None and digest(raw) != external:
            return "MISMATCH"
        manifest = json.loads(raw, object_pairs_hook=unique)
        expected = {"example": PUBLIC, "private": PRIVATE}[manifest["kind"]]
        files = manifest["files"]
        if type(files) != dict or set(files) - expected:
            return "MISMATCH"
        actual = {p.name for p in paths} - {"manifest.json"}
        if actual - set(files):
            return "MISMATCH"
        if expected - actual:
            return "INCOMPLETE"
        for name, signature in files.items():
            if not re.fullmatch("[0-9a-f]{64}", signature) or digest((root/name).read_bytes()) != signature:
                return "MISMATCH"
        if manifest["kind"] == "private":
            lock = json.loads((root/"lock.json").read_bytes(), object_pairs_hook=unique)
            if (manifest["lock"] != files["lock.json"] or manifest["version"] != lock["version"]
                    or lock["files"]["harness/fifo_tb.sv"] != files["fifo_tb.sv"]
                    or lock["rtl"] != {k[:-2]: v for k,v in files.items() if k.endswith(".v")}):
                return "MISMATCH"
            for name in ("baseline", "balanced", "write_heavy", "witnesses"):
                row = json.loads((root/(name+".json")).read_bytes(), object_pairs_hook=unique)
                if row["lock"] != manifest["lock"]:
                    return "MISMATCH"
            summary = json.loads((root/"summary.json").read_bytes(), object_pairs_hook=unique)
            if any(summary[k]["lock"] != manifest["lock"] for k in ("baseline","balanced","write_heavy")):
                return "MISMATCH"
        return "INTEGRITY_OK"
    except FileNotFoundError:
        return "INCOMPLETE"
    except (KeyError, OSError, ValueError, TypeError, RecursionError):
        return "MISMATCH"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    status = verify(args.directory, args.sha256)
    print(status)
    raise SystemExit(int(status != "INTEGRITY_OK"))
