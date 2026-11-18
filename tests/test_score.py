"""Tests for protaudit.score (owner: Member C). Synthetic logs; no API or tools."""
import json

import pytest

from protaudit.manifest import ManifestRow
from protaudit.score import (Detection, by_state, column_sort_key, completeness, confusion, llm_logs,
                             load_all, majority, mcnemar_exact, metrics, overall, paired_tests,
                             stability)


def _row(fid, arm, state, label, base):
    return ManifestRow(file_id=fid, arm=arm, base_id=base, source_file="x.sol", state=state, label=label,
                       era="post08" if arm == "reentrancy" or state in ("S4", "S5") else "pre08",
                       protection="p", solc_version="0.8.24", path=f"data/build/{fid}.sol",
                       sha256=(fid.encode().hex() * 64)[:64], labelled_functions="", n_lines=5)


ROWS = [_row(f"ov-b0{b}-S{s}", "overflow", f"S{s}", "integer_overflow" if s in (1, 3, 5) else "none", f"b0{b}")
        for b in (2, 3) for s in range(1, 6)]
ROWS += [_row("re-r01-vulnerable", "reentrancy", "vulnerable", "reentrancy", "r01"),
         _row("re-r01-fixed", "reentrancy", "fixed", "none", "r01")]
MANIFEST = {r.file_id: r for r in ROWS}
PSHA = {"generic": "g" * 64, "version_aware": "v" * 64}


def _llm_record(fid, prompt, run, verdict, valid=True, psha=None):
    return {"file_id": fid, "prompt": prompt, "run": run, "valid": valid, "verdict": verdict,
            "file_sha256": MANIFEST[fid].sha256, "prompt_sha256": psha or PSHA[prompt]}


def _write(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def _truth_verdict(fid):
    r = MANIFEST[fid]
    return [r.label]


@pytest.fixture()
def results(tmp_path):
    res = tmp_path / "results"
    recs = []
    for run in (1, 2, 3):
        for r in ROWS:
            prompts = ["generic", "version_aware"] if r.arm == "overflow" else ["generic"]
            for p in prompts:
                verdict = _truth_verdict(r.file_id)
                # one wrong answer: b02-S2 generic run 1 flags overflow (a false positive)
                if (r.file_id, p, run) == ("ov-b02-S2", "generic", 1):
                    verdict = ["integer_overflow"]
                recs.append(_llm_record(r.file_id, p, run, verdict))
    recs.append(_llm_record("ov-b03-S1", "generic", 1, ["none"], psha="0" * 64))  # stale prompt: ignored
    _write(res / "llm" / "anthropic__claude-sonnet-5-5.jsonl", recs)
    _write(res / "llm" / "anthropic__claude-sonnet-5-5__pilot.jsonl", recs[:3])   # pilot: ignored
    _write(res / "llm" / "mock__mock.jsonl", recs[:3])                            # mock: ignored
    _write(res / "slither" / "results.jsonl", [
        {"file_id": "re-r01-vulnerable", "success": True, "verdict": ["reentrancy"], "file_sha256": MANIFEST["re-r01-vulnerable"].sha256},
        {"file_id": "re-r01-fixed", "success": True, "verdict": ["reentrancy"], "file_sha256": MANIFEST["re-r01-fixed"].sha256},
    ])
    myth = []
    for r in ROWS:
        rec = {"file_id": r.file_id, "success": r.file_id != "ov-b03-S5", "verdict": _truth_verdict(r.file_id),
               "file_sha256": r.sha256, "issues": []}
        if r.file_id == "re-r01-vulnerable":
            rec["issues"] = [{"swc_id": "107", "title": "External Call To User-Supplied Address"},
                             {"swc_id": "107", "title": "State access after external call"}]
        if r.file_id == "re-r01-fixed":   # flagged only by the generic warning
            rec["verdict"] = ["reentrancy"]
            rec["issues"] = [{"swc_id": "107", "title": "External Call To User-Supplied Address"}]
        myth.append(rec)
    _write(res / "mythril" / "results.jsonl", myth)
    return res


def test_only_main_logs_are_scored(results):
    assert [m for m, _ in llm_logs(results)] == ["claude-sonnet-5-5"]
    assert sorted(m for m, _ in llm_logs(results, include_mock=True)) == ["claude-sonnet-5-5", "mock"]


def test_load_skips_stale_records_and_counts(results):
    dets, sources = load_all(results, ROWS, PSHA)
    llm = [d for d in dets if d.kind == "llm"]
    assert len(llm) == 10 * 2 * 3 + 2 * 3          # stale-prompt record dropped
    assert len(sources) == 3
    assert {d.detector for d in dets} == {"Sonnet 5.5", "Slither", "Mythril", "Mythril, state access only"}
    assert {d.arm for d in dets if d.detector == "Mythril, state access only"} == {"reentrancy"}


def test_confusion_and_metrics(results):
    dets, _ = load_all(results, ROWS, PSHA)
    ov = {r["column"]: r for r in overall(dets) if r["arm"] == "overflow"}
    g = ov["Sonnet 5.5 (generic)"]
    assert (g["tp"], g["fp"], g["tn"], g["fn"]) == (18, 1, 11, 0)
    assert g["precision"] == pytest.approx(18 / 19) and g["recall"] == 1.0
    assert g["fpr"] == pytest.approx(1 / 12)
    m = ov["Mythril"]
    assert (m["tp"], m["fn"], m["invalid"]) == (5, 1, 1)   # failed run counts as not flagged
    re = {r["column"]: r for r in overall(dets) if r["arm"] == "reentrancy"}
    assert (re["Slither"]["tp"], re["Slither"]["fp"]) == (1, 1)


def test_by_state_flag_rate(results):
    dets, _ = load_all(results, ROWS, PSHA)
    s2 = next(r for r in by_state(dets) if r["column"] == "Sonnet 5.5 (generic)" and r["state"] == "S2")
    assert (s2["n"], s2["flagged"]) == (6, 1) and s2["flag_rate"] == pytest.approx(1 / 6)


def test_majority_and_stability(results):
    dets, _ = load_all(results, ROWS, PSHA)
    assert majority(dets)[("Sonnet 5.5 (generic)", "ov-b02-S2")] is False   # 1 of 3 runs flagged
    st = {(r["column"], r["arm"]): r for r in stability(dets)}
    assert st[("Sonnet 5.5 (generic)", "overflow")]["identical"] == 9
    assert st[("Sonnet 5.5 (version-aware)", "overflow")]["share"] == 1.0
    assert all(r["column"] not in ("Slither", "Mythril") for r in stability(dets))


def test_paired_tests_and_mcnemar(results):
    dets, _ = load_all(results, ROWS, PSHA)
    tests = paired_tests(dets)
    kinds = {t["test"] for t in tests}
    assert kinds == {"state", "prompt", "detector"}
    prompt = next(t for t in tests if t["test"] == "prompt")
    assert prompt["pairs"] == 10 and prompt["p_value"] == 1.0
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(0, 6) == pytest.approx(0.03125)


def test_metrics_undefined_cases():
    c = confusion([])
    assert metrics(c)["precision"] is None and metrics(c)["f1"] is None
    d = Detection("X", "tool", "-", 1, "f", "reentrancy", "r01", "fixed", False, False, True)
    assert metrics(confusion([d]))["fpr"] == 0.0 and metrics(confusion([d]))["recall"] is None


def test_completeness_flags_missing_calls(results):
    dets, _ = load_all(results, ROWS, PSHA)
    comp = {(c["column"], c["arm"]): c for c in completeness(dets, ROWS, runs=3)}
    assert comp[("Sonnet 5.5 (generic)", "overflow")]["complete"]
    partial = [d for d in dets if not (d.column == "Slither" and d.file_id == "re-r01-fixed")]
    comp2 = {(c["column"], c["arm"]): c for c in completeness(partial, ROWS, runs=3)}
    assert not comp2[("Slither", "reentrancy")]["complete"]


def test_column_order():
    cols = ["Mythril", "Haiku 5.5 (generic)", "Slither", "Sonnet 5.5 (version-aware)", "Sonnet 5.5 (generic)"]
    assert sorted(cols, key=column_sort_key) == [
        "Sonnet 5.5 (generic)", "Sonnet 5.5 (version-aware)", "Haiku 5.5 (generic)", "Slither", "Mythril"]


def test_mythril_state_access_sensitivity(results):
    dets, _ = load_all(results, ROWS, PSHA)
    re = {r["column"]: r for r in overall(dets) if r["arm"] == "reentrancy"}
    assert (re["Mythril"]["tp"], re["Mythril"]["fp"]) == (1, 1)                    # primary SWC-107 mapping
    strict = re["Mythril, state access only"]
    assert (strict["tp"], strict["fp"], strict["tn"]) == (1, 0, 1)                 # generic warning ignored
    assert column_sort_key("Mythril") < column_sort_key("Mythril, state access only")
