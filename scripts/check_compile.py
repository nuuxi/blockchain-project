"""Compile every file in data/manifest.csv with its pinned solc version (owner: Member B).

Usage:  python scripts/check_compile.py

Installs the needed solc versions with py-solc-x (first run needs network), compiles each file,
and writes results/compile_check.json with run metadata. A base counts as complete when all
five states compile; the script reports whether the full design (>= 8 complete bases) holds or
the Week 10 fallback (S1/S4/S5) applies. Exit code 1 if any file fails to compile.
"""
from __future__ import annotations

import subprocess
import sys
from collections import defaultdict

import solcx
from solcx.install import get_executable

from protaudit import meta
from protaudit.config import load_config
from protaudit.manifest import check_files, read_manifest


def ensure_solc(version: str) -> str:
    installed = {str(v) for v in solcx.get_installed_solc_versions()}
    if version not in installed:
        print(f"installing solc {version} ...")
        solcx.install_solc(version)
    return str(get_executable(version))


def compile_one(solc_path: str, file_path, timeout_s: int = 120) -> dict:
    # Run in the file's folder with a bare file name: old solc versions mis-read Windows drive paths.
    proc = subprocess.run([solc_path, "--bin", file_path.name], cwd=file_path.parent,
                          capture_output=True, text=True, timeout=timeout_s)
    stderr = proc.stderr.strip()
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "n_warnings": stderr.count("Warning:"),
        "stderr": stderr if proc.returncode != 0 else "",
    }


def main() -> int:
    cfg = load_config(apply_env=False)
    rows = read_manifest(cfg.path("manifest"))
    problems = check_files(rows, cfg.root)
    if problems:
        print("Built files do not match the manifest (run scripts/build_dataset.py --check):", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 1

    executables = {v: ensure_solc(v) for v in sorted({r.solc_version for r in rows})}
    results = []
    for row in rows:
        res = compile_one(executables[row.solc_version], cfg.root / row.path)
        results.append({"file_id": row.file_id, "solc_version": row.solc_version, **res})
        status = "ok  " if res["ok"] else "FAIL"
        print(f"{status} {row.file_id:<22} solc {row.solc_version}  warnings={res['n_warnings']}")
        if not res["ok"]:
            print("     " + res["stderr"].replace("\n", "\n     "))

    ok_states = defaultdict(set)
    for row, res in zip(rows, results):
        if row.arm == "overflow" and res["ok"]:
            ok_states[row.base_id].add(row.state)
    all_states = set(cfg.states.states)
    complete = sorted(b for b, s in ok_states.items() if s == all_states)
    need = cfg.states.min_complete_bases_for_full_design
    design = "full (S1-S5)" if len(complete) >= need else f"fallback {cfg.states.fallback_states}"
    failed = [r["file_id"] for r in results if not r["ok"]]

    out = {
        "meta": meta.collect(cfg.root, extra={
            "step": "compile_check",
            "solc_versions": sorted(executables),
        }),
        "summary": {
            "files": len(results),
            "compiled": len(results) - len(failed),
            "failed": failed,
            "complete_bases": complete,
            "min_complete_bases_for_full_design": need,
            "design": design,
        },
        "files": results,
    }
    path = cfg.path("results") / "compile_check.json"
    meta.write_json(path, out)
    print(f"\n{len(results) - len(failed)}/{len(results)} files compile; "
          f"{len(complete)} complete bases -> design: {design}")
    print(f"wrote {path.relative_to(cfg.root).as_posix()}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
