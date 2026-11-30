"""Tests for protaudit.facts (owner: Member C). Synthetic logs only."""
import json

from protaudit.facts import (GENERIC_CALL_WARNING, collect, compile_facts, llm_log_facts,
                             mythril_facts, slither_facts, to_markdown)
from protaudit.manifest import ManifestRow

STATE_ACCESS = "State access after external call"


def _row(fid, arm, state, label, base, solc):
    return ManifestRow(file_id=fid, arm=arm, base_id=base, source_file="x.sol", state=state, label=label,
                       era="post08", protection="p", solc_version=solc, path=f"data/build/{fid}.sol",
                       sha256="0" * 64, labelled_functions="", n_lines=5)


ROWS = [_row("ov-b02-S1", "overflow", "S1", "integer_overflow", "b02", "0.4.26"),
        _row("ov-b02-S4", "overflow", "S4", "none", "b02", "0.8.24"),
        _row("re-r01-vulnerable", "reentrancy", "vulnerable", "reentrancy", "r01", "0.8.29"),
        _row("re-r01-fixed", "reentrancy", "fixed", "none", "r01", "0.8.29")]


def _myth(fid, arm, state, verdict, titles, near=False, dur=10.0, extra=()):
    issues = [{"swc_id": "107", "title": t} for t in titles] + [{"swc_id": s, "title": "x"} for s in extra]
    return {"file_id": fid, "arm": arm, "state": state, "verdict": verdict, "issues": issues,
            "success": True, "near_execution_timeout": near, "timed_out": False, "duration_s": dur,
            "execution_timeout_s": 300, "input": "creation_bytecode", "mythril_version": "v0.24.7",
            "image_id": "sha256:abc"}


def test_mythril_facts_explain_false_positives():
    recs = [
        _myth("ov-b02-S1", "overflow", "S1", ["integer_overflow"], [], dur=6.0, extra=("114", "116", "116")),
        _myth("ov-b02-S4", "overflow", "S4", ["none"], [], near=True, dur=305.6),
        _myth("re-r01-vulnerable", "reentrancy", "vulnerable", ["reentrancy"], [GENERIC_CALL_WARNING, STATE_ACCESS]),
        _myth("re-r01-fixed", "reentrancy", "fixed", ["reentrancy"], [GENERIC_CALL_WARNING]),
        _myth("re-r02-fixed", "reentrancy", "fixed", ["reentrancy"], [GENERIC_CALL_WARNING, STATE_ACCESS]),
        _myth("re-r06-fixed", "reentrancy", "fixed", ["none"], []),
    ]
    f = mythril_facts(recs)
    assert f["reached_execution_budget"] == ["ov-b02-S4"]
    assert f["reentrancy_fixed_flagged_only_by_generic_warning"] == ["re-r01-fixed"]
    assert f["reentrancy_fixed_flagged_with_state_access"] == ["re-r02-fixed"]
    assert f["reentrancy_vulnerable_with_state_access"] == 1 and f["reentrancy_vulnerable_files"] == 1
    assert f["off_target_swc_issue_counts"] == {"114": 1, "116": 2}
    assert f["duration_s_max"] == 305.6 and f["failed"] == []


def test_slither_facts():
    recs = [{"file_id": "re-r02-fixed", "state": "fixed", "verdict": ["reentrancy"], "checks": ["reentrancy-eth"],
             "success": True, "tool_version": "0.11.3", "duration_s": 4.0},
            {"file_id": "re-r01-fixed", "state": "fixed", "verdict": ["none"], "checks": [], "success": True,
             "tool_version": "0.11.3", "duration_s": 3.0}]
    f = slither_facts(recs)
    assert f["fixed_files_flagged"] == {"re-r02-fixed": ["reentrancy-eth"]}
    assert f["tool_version"] == ["0.11.3"] and f["duration_s_median"] == 3.5


def test_llm_log_facts():
    recs = [{"valid": True, "attempts": 1, "model_reported": "m-1", "sampling_sent": {"max_tokens": 2048},
             "timestamp_utc": "2026-11-29T22:51:13Z", "input_tokens": 600, "output_tokens": 300, "duration_s": 4.0},
            {"valid": False, "attempts": 2, "model_reported": "m-1", "sampling_sent": {"max_tokens": 2048},
             "timestamp_utc": "2026-11-30T01:00:00Z", "input_tokens": 700, "output_tokens": 100, "duration_s": 2.0,
             "findings_mismatch": True}]
    f = llm_log_facts(recs)
    assert (f["calls"], f["valid"], f["invalid_after_retry"], f["needed_retry"]) == (2, 1, 1, 1)
    assert f["first_call_utc_date"] == "2026-11-29" and f["last_call_utc_date"] == "2026-11-30"
    assert f["input_tokens_total"] == 1300 and f["output_tokens_median"] == 200
    assert f["sampling_sent"] == [{"max_tokens": 2048}] and f["verdict_findings_mismatch"] == 1


def test_compile_facts():
    cc = {"summary": {"compiled": 2, "files": 2, "failed": [], "complete_bases": ["b02"], "design": "full"},
          "files": [{"solc_version": "0.4.26", "n_warnings": 1}, {"solc_version": "0.8.24", "n_warnings": 2}]}
    assert compile_facts(cc)["warnings_per_solc"] == {"0.4.26": 1, "0.8.24": 2}


def test_collect_and_markdown_are_deterministic(tmp_path):
    res = tmp_path / "results"
    (res / "llm").mkdir(parents=True)
    (res / "mythril").mkdir()
    rec = {"valid": True, "attempts": 1, "timestamp_utc": "2026-11-29T00:00:00Z", "output_tokens": 10}
    (res / "llm" / "anthropic__claude-sonnet-5-5.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
    (res / "llm" / "anthropic__claude-sonnet-5-5__pilot.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
    (res / "llm" / "mock__mock.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
    (res / "mythril" / "results.jsonl").write_text(
        json.dumps(_myth("re-r01-fixed", "reentrancy", "fixed", ["reentrancy"], [GENERIC_CALL_WARNING])) + "\n",
        encoding="utf-8")
    lock = tmp_path / "SOURCES.lock.json"
    lock.write_text(json.dumps({"p05_suite": {"commit": "69fdf6b"}}), encoding="utf-8")
    facts = collect(tmp_path, ROWS, res, lock)
    assert list(facts["llm"]["main_logs"]) == ["anthropic__claude-sonnet-5-5.jsonl"]
    assert list(facts["llm"]["pilot_and_tagged_logs"]) == ["anthropic__claude-sonnet-5-5__pilot.jsonl"]
    assert facts["inputs"]["solc_versions"] == {"0.4.26": 1, "0.8.24": 1, "0.8.29": 2}
    assert facts["inputs"]["source_commits"] == {"p05_suite": "69fdf6b"}
    md = to_markdown(facts)
    assert md == to_markdown(collect(tmp_path, ROWS, res, lock))
    assert "only by generic warning | `re-r01-fixed`" in md and "\r" not in md
    assert "`{\"max_tokens\": 2048}`" in to_markdown({"inputs": {}, "llm": {"main_logs": {"x.jsonl": {
        "sampling_sent": [{"max_tokens": 2048}]}}, "pilot_and_tagged_logs": {}}})
