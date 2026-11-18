"""Run the LLM auditor on the files in data/manifest.csv (owner: Member C).

Usage:
  python scripts/run_llm.py --dry-run             show the plan and the number of calls, call nothing
  python scripts/run_llm.py --tag pilot --limit 5   pilot: 5 calls in a separate log
  python scripts/run_llm.py --tag pilot2 --file ov-b12-S1 --file re-r01-fixed   chosen files only
  python scripts/run_llm.py                       all pending calls (see --dry-run for the number)
  python scripts/run_llm.py --provider mock       offline test run (written to a separate log)

Plan: for run in 1..k, for each arm, for each prompt of that arm (config/experiment.yaml), for each
file of that arm. Every answer is appended to results/llm/<provider>__<model>.jsonl at once, so the
run can be stopped and restarted; calls already in the log with the same prompt text and file hash
are skipped (answers to an older prompt or file version are ignored, not reused). API errors are
not logged (they are retried on the next start). Run metadata goes to results/llm/<provider>__<model>.meta.json.
"""
from __future__ import annotations

import argparse
import sys
import time

from protaudit import meta
from protaudit.config import load_config
from protaudit.llm import audit, build_user_message, load_env, make_provider
from protaudit.manifest import check_files, read_manifest, read_text_lf, sha256_text
from protaudit.runlog import append_record, done_keys, pending, read_records, slug

KEY = ("file_id", "prompt", "run")


def plan(cfg, rows, arms: list[str]) -> list[dict]:
    items = []
    for run in range(1, cfg.experiment.runs_per_file + 1):
        for arm in arms:
            for prompt in cfg.experiment.arms[arm].prompts:
                for row in rows:
                    if row.arm == arm:
                        items.append({"file_id": row.file_id, "prompt": prompt, "run": run, "row": row})
    return items


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--provider", choices=["anthropic", "openai", "mock"], help="override config/env")
    ap.add_argument("--model", help="override config/env")
    ap.add_argument("--arm", choices=["overflow", "reentrancy"], action="append",
                    help="limit to one arm (repeatable); default both")
    ap.add_argument("--limit", type=int, help="make at most this many calls")
    ap.add_argument("--tag", help="separate log for this session, e.g. 'pilot' (not used for results)")
    ap.add_argument("--file", action="append", help="only these file_ids (repeatable)")
    ap.add_argument("--prompt", action="append", help="only these prompts (repeatable)")
    ap.add_argument("--dry-run", action="store_true", help="print the plan only")
    args = ap.parse_args()

    cfg = load_config()
    load_env(cfg.root)
    llm_cfg = cfg.experiment.llm.model_copy(update={
        k: v for k, v in {"provider": args.provider, "model": args.model}.items() if v})
    if llm_cfg.provider == "mock" and not args.model:
        llm_cfg = llm_cfg.model_copy(update={"model": "mock"})

    rows = read_manifest(cfg.path("manifest"))
    problems = check_files(rows, cfg.root)
    if problems:
        print("Built files do not match the manifest; run scripts/build_dataset.py first:", file=sys.stderr)
        for p in problems[:10]:
            print("  " + p, file=sys.stderr)
        return 1

    arms = args.arm or ["overflow", "reentrancy"]
    name = f"{slug(llm_cfg.provider)}__{slug(llm_cfg.model)}" + (f"__{slug(args.tag)}" if args.tag else "")
    log_path = cfg.path("results") / "llm" / f"{name}.jsonl"
    meta_path = cfg.path("results") / "llm" / f"{name}.meta.json"
    items = plan(cfg, rows, arms)
    if args.file:
        unknown = sorted(set(args.file) - {r.file_id for r in rows})
        if unknown:
            print(f"unknown file_id(s): {unknown}", file=sys.stderr)
            return 1
        items = [i for i in items if i["file_id"] in set(args.file)]
    if args.prompt:
        items = [i for i in items if i["prompt"] in set(args.prompt)]
    prompts = {p: cfg.prompt_text(p) for p in cfg.experiment.prompts}
    prompt_sha = {p: sha256_text(t) for p, t in prompts.items()}
    file_sha = {r.file_id: r.sha256 for r in rows}
    current = [r for r in read_records(log_path)
               if r.get("prompt_sha256") == prompt_sha.get(r.get("prompt"))
               and r.get("file_sha256") == file_sha.get(r.get("file_id"))]
    done = done_keys(current, KEY)
    todo = list(pending(items, done, KEY))
    n_done = len(items) - len(todo)
    if args.limit is not None:
        todo = todo[: args.limit]

    est_in = sum(len(build_user_message(prompts[i["prompt"]], read_text_lf(cfg.root / i["row"].path))) // 4
                 for i in todo)
    print(f"{llm_cfg.provider} / {llm_cfg.model}: {len(items)} planned calls, "
          f"{n_done} already in "
          f"{log_path.relative_to(cfg.root).as_posix()}, {len(todo)} to make now "
          f"(~{est_in:,} input tokens)")
    if args.dry_run or not todo:
        return 0

    provider = make_provider(llm_cfg)
    started = meta.utc_now()
    n_ok = n_invalid = n_error = 0
    for idx, item in enumerate(todo, start=1):
        row = item["row"]
        source = read_text_lf(cfg.root / row.path)
        prompt_text = prompts[item["prompt"]]
        t0 = time.time()
        try:
            result = audit(provider, prompt_text, source, cfg.experiment.llm.max_retries_invalid_json)
        except Exception as exc:  # API or network error: not logged, retried on the next start
            n_error += 1
            print(f"[{idx}/{len(todo)}] ERROR {row.file_id} {item['prompt']} run{item['run']}: "
                  f"{type(exc).__name__}: {exc}", file=sys.stderr)
            if n_error >= 5:
                print("5 API errors: stopping. Fix the cause and run again (finished calls are kept).",
                      file=sys.stderr)
                break
            continue
        record = {
            "file_id": row.file_id, "arm": row.arm, "base_id": row.base_id, "state": row.state,
            "label": row.label, "prompt": item["prompt"], "run": item["run"],
            "provider": llm_cfg.provider, "model": llm_cfg.model,
            "sampling_sent": provider.sampling_sent(),
            "prompt_sha256": sha256_text(prompt_text), "file_sha256": row.sha256,
            "timestamp_utc": meta.utc_now(), "duration_s": round(time.time() - t0, 2),
            **result,
        }
        append_record(log_path, record)
        if result["valid"]:
            n_ok += 1
        else:
            n_invalid += 1
        print(f"[{idx}/{len(todo)}] {row.file_id:<18} {item['prompt']:<13} run{item['run']} -> "
              f"{','.join(result['verdict']) if result['valid'] else 'INVALID'}")

    records = read_records(log_path)
    meta.write_json(meta_path, {
        "meta": meta.collect(cfg.root, extra={"step": "run_llm", "started_utc": started}),
        "llm": {**llm_cfg.model_dump(), "sampling_sent": provider.sampling_sent()},
        "runs_per_file": cfg.experiment.runs_per_file,
        "prompts_sha256": {p: sha256_text(t) for p, t in prompts.items()},
        "seed": cfg.experiment.seed,
        "log": log_path.relative_to(cfg.root).as_posix(),
        "records_in_log": len(records),
        "planned_calls": len(items),
        "models_reported": sorted({r.get("model_reported") or "" for r in records}),
        "input_tokens_total": sum(r.get("input_tokens", 0) for r in records),
        "output_tokens_total": sum(r.get("output_tokens", 0) for r in records),
    })
    print(f"\nthis session: {n_ok} valid, {n_invalid} invalid after retry, {n_error} API errors; "
          f"log now holds {len(records)}/{len(items)} calls")
    return 1 if n_error else 0


if __name__ == "__main__":
    sys.exit(main())
