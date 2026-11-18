"""Run Mythril (Docker) on every file in the manifest (owner: Member B).

Usage:
  python scripts/run_mythril.py --check        check Docker and the image, analyse nothing
  python scripts/run_mythril.py --limit 2      pilot on two files
  python scripts/run_mythril.py                all pending files in the manifest

Each file is compiled to creation bytecode with its pinned solc (0.8 files for the Paris EVM),
written to data/build/bytecode/ (git-ignored), and analysed with
  docker run --rm -v <bytecode dir>:/work:ro mythril/myth:0.24.7 analyze -f /work/<id>.hex -o json ...
One record per file is appended to results/mythril/results.jsonl (files already there are
skipped); metadata to results/mythril/meta.json. Timeouts are recorded, not hidden.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time

from protaudit import meta
from protaudit.config import load_config
from protaudit.manifest import check_files, read_manifest, write_text_lf
from protaudit.runlog import append_record, done_keys, pending, read_records
from protaudit.solc import solc_executable
from protaudit.static_tools import compile_bytecode, mythril_command, parse_mythril

KEY = ("file_id",)


def docker_info(image: str) -> dict:
    def run(cmd):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=600)
            return p.returncode, (p.stdout or p.stderr).strip()
        except FileNotFoundError:
            return 127, "docker not found"
    code, server = run(["docker", "version", "--format", "{{.Server.Version}}"])
    if code != 0:
        raise RuntimeError("Docker is not running (start Docker Desktop). " + server[:300])
    code, image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", image])
    if code != 0:
        print(f"pulling {image} (first time only) ...")
        code, out = run(["docker", "pull", image])
        if code != 0:
            raise RuntimeError(f"cannot pull {image}: {out[-300:]}")
        code, image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", image])
    _, myth_version = run(["docker", "run", "--rm", image, "version"])
    return {"docker_server": server, "image": image, "image_id": image_id, "mythril_version": myth_version}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--arm", choices=["overflow", "reentrancy"], action="append",
                    help="arm(s) to analyse; default both")
    ap.add_argument("--limit", type=int, help="analyse at most this many files")
    ap.add_argument("--check", action="store_true", help="only check Docker and the image")
    args = ap.parse_args()

    cfg = load_config(apply_env=False)
    mc = cfg.tools.mythril
    try:
        info = docker_info(mc.docker_image)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Docker {info['docker_server']}; {info['image']} ({info['image_id'][:19]}); {info['mythril_version']}")
    if args.check:
        return 0

    rows = read_manifest(cfg.path("manifest"))
    if check_files(rows, cfg.root):
        print("Built files do not match the manifest; run scripts/build_dataset.py first.", file=sys.stderr)
        return 1
    arms = args.arm or ["overflow", "reentrancy"]
    log_path = cfg.path("results") / "mythril" / "results.jsonl"
    code_dir = cfg.path("build") / "bytecode"
    items = [{"file_id": r.file_id, "row": r} for r in rows if r.arm in arms]
    todo = list(pending(items, done_keys(read_records(log_path), KEY), KEY))
    if args.limit is not None:
        todo = todo[: args.limit]
    print(f"{len(items)} files planned, {len(todo)} to analyse now "
          f"(up to {mc.execution_timeout_s}s each)")

    n_fail = 0
    for idx, item in enumerate(todo, start=1):
        row = item["row"]
        src = cfg.root / row.path
        t0 = time.time()
        evm = mc.bytecode_evm_version_post08
        try:
            contract, code = compile_bytecode(solc_executable(row.solc_version), src, row.solc_version, evm)
        except (RuntimeError, ValueError) as exc:
            parsed, contract, timed_out = {"success": False, "error": str(exc), "swc_ids": [], "issues": []}, None, False
        else:
            code_file = f"{row.file_id}.hex"
            write_text_lf(code_dir / code_file, code + "\n")
            cmd = mythril_command(mc.docker_image, code_dir, code_file, mc.execution_timeout_s,
                                  mc.transaction_count)
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                                      errors="replace", timeout=mc.process_timeout_s)
                parsed = parse_mythril(proc.stdout, mc.overflow_swc, mc.reentrancy_swc)
                if not parsed["success"] and proc.stderr:
                    parsed["error"] = f"{parsed['error']} | stderr: {proc.stderr.strip()[-500:]}"
                timed_out = False
            except subprocess.TimeoutExpired:
                parsed = {"success": False, "error": f"process timeout after {mc.process_timeout_s}s",
                          "swc_ids": [], "issues": []}
                timed_out = True
        duration = round(time.time() - t0, 2)
        record = {
            "file_id": row.file_id, "arm": row.arm, "base_id": row.base_id, "state": row.state,
            "label": row.label, "tool": "mythril", "image": info["image"], "image_id": info["image_id"],
            "mythril_version": info["mythril_version"], "solc_version": row.solc_version,
            "input": "creation_bytecode", "contract": contract,
            "evm_version": evm if row.era == "post08" else "solc default",
            "file_sha256": row.sha256, "execution_timeout_s": mc.execution_timeout_s,
            "transaction_count": mc.transaction_count, "timed_out": timed_out,
            "near_execution_timeout": duration >= mc.execution_timeout_s,
            "duration_s": duration, "timestamp_utc": meta.utc_now(), **parsed,
        }
        append_record(log_path, record)
        n_fail += 0 if parsed["success"] else 1
        shown = ",".join(parsed.get("verdict", [])) if parsed["success"] else "FAILED: " + parsed["error"][:120]
        print(f"[{idx}/{len(todo)}] {row.file_id:<18} {duration:>6.1f}s -> {shown}")

    records = read_records(log_path)
    meta.write_json(cfg.path("results") / "mythril" / "meta.json", {
        "meta": meta.collect(cfg.root, extra={"step": "run_mythril", **info}),
        "settings": mc.model_dump(),
        "records_in_log": len(records),
        "failed_in_log": sum(1 for r in records if not r.get("success")),
    })
    print(f"\n{len(todo) - n_fail}/{len(todo)} analysed this session; log holds {len(records)} files")
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
