"""Run Slither on the reentrancy files (owner: Member B).

Usage:
  python scripts/run_slither.py                 the 16 reentrancy files (proposal, SQ3)
  python scripts/run_slither.py --arm overflow  also possible; Slither has no overflow detector

Detectors: config/tools.yaml slither.reentrancy_detectors. One record per file is appended to
results/slither/results.jsonl (files already there are skipped); metadata to results/slither/meta.json.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time

from protaudit import meta
from protaudit.config import load_config
from protaudit.manifest import check_files, read_manifest
from protaudit.runlog import append_record, done_keys, pending, read_records
from protaudit.solc import solc_executable
from protaudit.static_tools import parse_slither, slither_command, utf8_env

KEY = ("file_id",)


def slither_version() -> str:
    proc = subprocess.run([sys.executable, "-m", "slither", "--version"], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=utf8_env())
    return (proc.stdout or proc.stderr).strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--arm", choices=["overflow", "reentrancy"], action="append",
                    help="arm(s) to analyse; default reentrancy")
    ap.add_argument("--limit", type=int, help="analyse at most this many files")
    args = ap.parse_args()

    cfg = load_config(apply_env=False)
    sc = cfg.tools.slither
    rows = read_manifest(cfg.path("manifest"))
    problems = check_files(rows, cfg.root)
    if problems:
        print("Built files do not match the manifest; run scripts/build_dataset.py first.", file=sys.stderr)
        return 1
    arms = args.arm or ["reentrancy"]
    log_path = cfg.path("results") / "slither" / "results.jsonl"
    items = [{"file_id": r.file_id, "row": r} for r in rows if r.arm in arms]
    todo = list(pending(items, done_keys(read_records(log_path), KEY), KEY))
    if args.limit is not None:
        todo = todo[: args.limit]
    version = slither_version()
    print(f"Slither {version}: {len(items)} files planned, {len(todo)} to analyse now")

    n_fail = 0
    for idx, item in enumerate(todo, start=1):
        row = item["row"]
        path = cfg.root / row.path
        solc = solc_executable(row.solc_version)
        t0 = time.time()
        try:
            proc = subprocess.run(slither_command(path.name, solc, sc.reentrancy_detectors),
                                  cwd=path.parent, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", env=utf8_env(), timeout=sc.timeout_s)
            parsed = parse_slither(proc.stdout, sc.reentrancy_detectors)
            if not parsed["success"] and proc.stderr:
                parsed["error"] = f"{parsed['error']} | stderr: {proc.stderr.strip()[-500:]}"
            timed_out = False
        except subprocess.TimeoutExpired:
            parsed = {"success": False, "error": f"timeout after {sc.timeout_s}s", "checks": [], "findings": []}
            timed_out = True
        record = {
            "file_id": row.file_id, "arm": row.arm, "base_id": row.base_id, "state": row.state,
            "label": row.label, "tool": "slither", "tool_version": version,
            "solc_version": row.solc_version, "file_sha256": row.sha256,
            "detectors": sc.reentrancy_detectors, "timed_out": timed_out,
            "duration_s": round(time.time() - t0, 2), "timestamp_utc": meta.utc_now(), **parsed,
        }
        append_record(log_path, record)
        n_fail += 0 if parsed["success"] else 1
        shown = ",".join(parsed.get("verdict", [])) if parsed["success"] else "FAILED: " + parsed["error"][:120]
        print(f"[{idx}/{len(todo)}] {row.file_id:<18} -> {shown}")

    records = read_records(log_path)
    meta.write_json(cfg.path("results") / "slither" / "meta.json", {
        "meta": meta.collect(cfg.root, extra={"step": "run_slither", "slither_version": version}),
        "detectors": sc.reentrancy_detectors,
        "timeout_s": sc.timeout_s,
        "records_in_log": len(records),
        "failed_in_log": sum(1 for r in records if not r.get("success")),
    })
    print(f"\n{len(todo) - n_fail}/{len(todo)} analysed this session; log holds {len(records)} files")
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
