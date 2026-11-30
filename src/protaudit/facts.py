"""Every number the paper text quotes that is not already in Tables 1-2 (owner: Member C).

Collected from committed files only (manifest, source lock, compile check, detector logs), so a
sentence such as "Mythril reached its 300 s budget on two files" can be traced to a script.
Output is deterministic: running it twice on the same logs gives identical files.
"""
from __future__ import annotations

import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Optional

from protaudit.manifest import ManifestRow
from protaudit.runlog import read_records
from protaudit.score import MYTHRIL_STATE_ACCESS_TITLE, llm_logs

GENERIC_CALL_WARNING = "External Call To User-Supplied Address"


def _date_range(records: list[dict]) -> tuple[Optional[str], Optional[str]]:
    stamps = sorted(r["timestamp_utc"] for r in records if r.get("timestamp_utc"))
    return (stamps[0][:10], stamps[-1][:10]) if stamps else (None, None)


def _median(values: list[float]) -> Optional[float]:
    return round(statistics.median(values), 2) if values else None


def inputs_facts(rows: list[ManifestRow], lock: dict) -> dict:
    per_arm = Counter(r.arm for r in rows)
    per_state = Counter((r.arm, r.state) for r in rows)
    return {
        "files_total": len(rows),
        "files_per_arm": dict(sorted(per_arm.items())),
        "files_per_state": {f"{a}/{s}": n for (a, s), n in sorted(per_state.items())},
        "overflow_bases": sorted({r.base_id for r in rows if r.arm == "overflow"}),
        "reentrancy_pairs": len({r.base_id for r in rows if r.arm == "reentrancy"}),
        "solc_versions": dict(sorted(Counter(r.solc_version for r in rows).items())),
        "source_commits": {k: v.get("commit") for k, v in sorted(lock.items())},
    }


def compile_facts(compile_check: dict) -> dict:
    files = compile_check.get("files", [])
    warnings = defaultdict(int)
    for f in files:
        warnings[f.get("solc_version")] += int(f.get("n_warnings", 0))
    s = compile_check.get("summary", {})
    return {
        "compiled": s.get("compiled"), "files": s.get("files"), "failed": s.get("failed", []),
        "complete_bases": len(s.get("complete_bases", [])), "design": s.get("design"),
        "warnings_per_solc": dict(sorted(warnings.items())),
    }


def llm_log_facts(records: list[dict]) -> dict:
    first, last = _date_range(records)
    sampling = sorted({json.dumps(r.get("sampling_sent", {}), sort_keys=True) for r in records})
    return {
        "calls": len(records),
        "valid": sum(1 for r in records if r.get("valid")),
        "invalid_after_retry": sum(1 for r in records if not r.get("valid")),
        "needed_retry": sum(1 for r in records if int(r.get("attempts", 1)) > 1),
        "verdict_findings_mismatch": sum(1 for r in records if r.get("findings_mismatch")),
        "models_reported": sorted({r.get("model_reported") or "" for r in records} - {""}),
        "sampling_sent": [json.loads(s) for s in sampling],
        "first_call_utc_date": first, "last_call_utc_date": last,
        "input_tokens_total": sum(int(r.get("input_tokens", 0)) for r in records),
        "output_tokens_total": sum(int(r.get("output_tokens", 0)) for r in records),
        "output_tokens_median": _median([r["output_tokens"] for r in records if "output_tokens" in r]),
        "duration_s_median": _median([r["duration_s"] for r in records if "duration_s" in r]),
    }


def llm_facts(results_dir: Path) -> dict:
    out = {"main_logs": {}, "pilot_and_tagged_logs": {}}
    main = {path.name for _, path in llm_logs(results_dir)}
    for path in sorted((Path(results_dir) / "llm").glob("*.jsonl")):
        if path.stem.startswith("mock__"):
            continue
        key = "main_logs" if path.name in main else "pilot_and_tagged_logs"
        out[key][path.name] = llm_log_facts(read_records(path))
    return out


def slither_facts(records: list[dict]) -> dict:
    fixed_flagged = {r["file_id"]: r.get("checks", []) for r in records
                     if r.get("state") == "fixed" and "reentrancy" in r.get("verdict", [])}
    return {
        "files": len(records),
        "failed": sorted(r["file_id"] for r in records if not r.get("success")),
        "timed_out": sorted(r["file_id"] for r in records if r.get("timed_out")),
        "tool_version": sorted({r.get("tool_version", "") for r in records} - {""}),
        "fixed_files_flagged": dict(sorted(fixed_flagged.items())),
        "duration_s_median": _median([r["duration_s"] for r in records if "duration_s" in r]),
    }


def mythril_facts(records: list[dict]) -> dict:
    def titles(r, swc):
        return sorted({i.get("title") for i in r.get("issues", []) if str(i.get("swc_id")) == swc})

    fixed = [r for r in records if r.get("arm") == "reentrancy" and r.get("state") == "fixed"]
    fixed_flagged = {r["file_id"]: titles(r, "107") for r in fixed if "reentrancy" in r.get("verdict", [])}
    only_generic = sorted(f for f, t in fixed_flagged.items() if t == [GENERIC_CALL_WARNING])
    with_state_access = sorted(f for f, t in fixed_flagged.items() if MYTHRIL_STATE_ACCESS_TITLE in t)
    vulnerable = [r for r in records if r.get("arm") == "reentrancy" and r.get("state") == "vulnerable"]
    off_target = Counter(str(i.get("swc_id")) for r in records for i in r.get("issues", [])
                         if str(i.get("swc_id")) not in ("101", "107"))
    durations = [r["duration_s"] for r in records if "duration_s" in r]
    return {
        "files": len(records),
        "failed": sorted(r["file_id"] for r in records if not r.get("success")),
        "process_timeouts": sorted(r["file_id"] for r in records if r.get("timed_out")),
        "reached_execution_budget": sorted(r["file_id"] for r in records if r.get("near_execution_timeout")),
        "execution_timeout_s": sorted({r.get("execution_timeout_s") for r in records} - {None}),
        "input": sorted({r.get("input", "") for r in records} - {""}),
        "mythril_version": sorted({r.get("mythril_version", "") for r in records} - {""}),
        "image_id": sorted({r.get("image_id", "") for r in records} - {""}),
        "duration_s_median": _median(durations),
        "duration_s_max": max(durations) if durations else None,
        "reentrancy_fixed_flagged": dict(sorted(fixed_flagged.items())),
        "reentrancy_fixed_flagged_only_by_generic_warning": only_generic,
        "reentrancy_fixed_flagged_with_state_access": with_state_access,
        "reentrancy_vulnerable_with_state_access": sum(
            1 for r in vulnerable if MYTHRIL_STATE_ACCESS_TITLE in titles(r, "107")),
        "reentrancy_vulnerable_files": len(vulnerable),
        "off_target_swc_issue_counts": dict(sorted(off_target.items())),
    }


def collect(root: Path, rows: list[ManifestRow], results_dir: Path, lock_path: Path) -> dict:
    lock = json.loads(Path(lock_path).read_text(encoding="utf-8")) if Path(lock_path).is_file() else {}
    facts = {"inputs": inputs_facts(rows, lock)}
    cc = Path(results_dir) / "compile_check.json"
    if cc.is_file():
        facts["compile_check"] = compile_facts(json.loads(cc.read_text(encoding="utf-8")))
    facts["llm"] = llm_facts(results_dir)
    for tool, fn in (("slither", slither_facts), ("mythril", mythril_facts)):
        path = Path(results_dir) / tool / "results.jsonl"
        if path.is_file():
            facts[tool] = fn(read_records(path))
    return facts


# ---------------------------------------------------------------- Markdown
def _fmt(v) -> str:
    if isinstance(v, list):
        if not v:
            return "none"
        return ", ".join(f"`{json.dumps(x, sort_keys=True)}`" if isinstance(x, dict)
                         else f"`{x}`" if isinstance(x, str) else str(x) for x in v)
    if isinstance(v, dict):
        return "; ".join(f"`{k}`: {_fmt(x) if isinstance(x, list) else x}" for k, x in v.items()) or "none"
    if isinstance(v, float):
        return f"{v:g}"
    return "--" if v is None else str(v)


def _section(title: str, data: dict) -> list[str]:
    lines = [f"## {title}", "", "| Fact | Value |", "|---|---|"]
    lines += [f"| {k.replace('_', ' ')} | {_fmt(v)} |" for k, v in data.items()]
    return lines + [""]


def to_markdown(facts: dict) -> str:
    out = ["# Facts quoted in the paper text",
           "",
           "Generated by `scripts/make_facts.py` from the committed manifest, source lock, compile check "
           "and detector logs. Do not edit by hand; cite these values instead of typing numbers.",
           ""]
    out += _section("Inputs", facts["inputs"])
    if "compile_check" in facts:
        out += _section("Compile check", facts["compile_check"])
    for name, data in facts["llm"]["main_logs"].items():
        out += _section(f"LLM log `{name}`", data)
    for name, data in facts["llm"]["pilot_and_tagged_logs"].items():
        out += _section(f"Pilot or tagged LLM log `{name}` (not scored)", data)
    if "slither" in facts:
        out += _section("Slither", facts["slither"])
    if "mythril" in facts:
        out += _section("Mythril", facts["mythril"])
    return "\n".join(out).rstrip("\n") + "\n"
