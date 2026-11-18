"""Score every committed detector log (owner: Member C).

Usage:  python scripts/score.py            (add --include-mock only to test the pipeline)

Reads data/manifest.csv, results/llm/<provider>__<model>.jsonl, results/slither/results.jsonl
and results/mythril/results.jsonl (whichever exist) and writes results/scores/:
  detections.csv   one row per detector call (the input of every other table)
  by_state.csv     counts and flag rate per detector, arm and state
  overall.csv      TP/FP/TN/FN, precision, recall, F1, FPR, accuracy per detector and arm
  stability.csv    share of files with identical verdicts across the k runs (LLMs)
  paired_tests.csv exploratory exact McNemar tests (state pairs, prompts, detectors)
  summary.json     run metadata, the logs used, and a completeness check
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from protaudit import meta
from protaudit.config import load_config
from protaudit.manifest import read_manifest, sha256_text
from protaudit.score import (as_dicts, by_state, completeness, load_all, overall, paired_tests,
                             stability)


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        if not rows:
            fh.write("")
            return
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: (f"{v:.6f}" if isinstance(v, float) else v) for k, v in row.items()})


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--include-mock", action="store_true", help="also score mock logs (pipeline tests only)")
    args = ap.parse_args()

    cfg = load_config(apply_env=False)
    rows = read_manifest(cfg.path("manifest"))
    prompt_sha = {p: sha256_text(cfg.prompt_text(p)) for p in cfg.experiment.prompts}
    results = cfg.path("results")
    dets, sources = load_all(results, rows, prompt_sha, include_mock=args.include_mock)
    if not dets:
        print("No scoreable detector logs found in results/.", file=sys.stderr)
        return 1

    out = results / "scores"
    tables = {
        "detections.csv": as_dicts(dets),
        "by_state.csv": by_state(dets),
        "overall.csv": overall(dets),
        "stability.csv": stability(dets),
        "paired_tests.csv": paired_tests(dets),
    }
    for name, table in tables.items():
        write_csv(out / name, table)

    complete = completeness(dets, rows, cfg.experiment.runs_per_file)
    meta.write_json(out / "summary.json", {
        "meta": meta.collect(cfg.root, extra={"step": "score"}),
        "sources": [Path(s).relative_to(cfg.root).as_posix() for s in sources],
        "prompts_sha256": prompt_sha,
        "manifest_files": len(rows),
        "detections": len(dets),
        "completeness": complete,
        "rules": {
            "positive_class": "arm's vulnerability label (integer_overflow / reentrancy)",
            "invalid_or_failed": "counted as not flagged; reported in 'invalid'",
            "paired_tests": "exact McNemar on per-file majority correctness (k = 3); exploratory",
        },
    })

    print(f"scored {len(dets)} detector calls from {len(sources)} logs -> {out.relative_to(cfg.root).as_posix()}/")
    for r in tables["overall.csv"]:
        fmt = lambda v: "  n/a" if v is None else f"{v:5.3f}"
        print(f"  {r['arm']:<10} {r['column']:<28} TP={r['tp']:<3} FP={r['fp']:<3} TN={r['tn']:<3} "
              f"FN={r['fn']:<3} P={fmt(r['precision'])} R={fmt(r['recall'])} F1={fmt(r['f1'])} "
              f"FPR={fmt(r['fpr'])} invalid={r['invalid']}")
    incomplete = [c for c in complete if not c["complete"]]
    for c in incomplete:
        print(f"  WARNING: {c['column']} ({c['arm']}) has {c['found']}/{c['expected']} calls", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
