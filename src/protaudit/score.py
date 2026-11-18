"""Turn the committed detector logs into the paper's numbers (owner: Member C).

Positive-class scoring for every detector (proposal, Section 4):
  overflow arm:   positive = "integer_overflow" in the verdict; truth = label "integer_overflow"
  reentrancy arm: positive = "reentrancy" in the verdict;       truth = label "reentrancy"
An invalid LLM answer or a failed tool run counts as "not flagged" and is reported separately.

Only answers for the current files and prompts are scored: an LLM record must carry the
SHA-256 of the file in data/manifest.csv and of the prompt text in config/prompts/.
Pilot logs (results/llm/<provider>__<model>__<tag>.jsonl) and mock logs are never scored.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional

from scipy.stats import binomtest

from protaudit.manifest import ManifestRow
from protaudit.runlog import read_records

TARGET = {"overflow": "integer_overflow", "reentrancy": "reentrancy"}
MODEL_NAMES = {"claude-sonnet-5-5": "Sonnet 5.5", "claude-haiku-5-5": "Haiku 5.5"}
TOOL_NAMES = {"slither": "Slither", "mythril": "Mythril", "mythril_state_access": "Mythril, state access only"}
# Post-hoc sensitivity analysis (docs/decisions.md): Mythril's SWC-107 also covers the warning
# "External Call To User-Supplied Address", which fires on any call to msg.sender. This variant
# counts a reentrancy finding only for the title below; the primary mapping stays SWC-107.
MYTHRIL_STATE_ACCESS_TITLE = "State access after external call"
PROMPT_NAMES = {"generic": "generic", "version_aware": "version-aware", "-": ""}
STATE_PAIRS = [("S1", "S4"), ("S4", "S5"), ("S1", "S2"), ("S2", "S3")]


@dataclass(frozen=True)
class Detection:
    detector: str      # e.g. "Sonnet 5.5", "Mythril"
    kind: str          # "llm" or "tool"
    prompt: str        # prompt name, or "-" for tools
    run: int
    file_id: str
    arm: str
    base_id: str
    state: str
    truth: bool        # file is labelled with the arm's vulnerability
    flagged: bool      # detector reported the arm's vulnerability
    valid: bool        # valid LLM answer / successful tool run

    @property
    def column(self) -> str:
        p = PROMPT_NAMES.get(self.prompt, self.prompt)
        return f"{self.detector} ({p})" if p else self.detector


# ---------------------------------------------------------------- loading
def llm_logs(results_dir: Path, include_mock: bool = False) -> list[tuple[str, Path]]:
    """(model, path) for every scoreable LLM log: <provider>__<model>.jsonl without a tag."""
    out = []
    for path in sorted((Path(results_dir) / "llm").glob("*.jsonl")):
        parts = path.stem.split("__")
        if len(parts) != 2:
            continue                      # pilot or other tagged log
        provider, model = parts
        if provider == "mock" and not include_mock:
            continue
        out.append((model, path))
    return out


def _base_fields(row: ManifestRow) -> dict:
    return {"file_id": row.file_id, "arm": row.arm, "base_id": row.base_id, "state": row.state,
            "truth": row.label == TARGET[row.arm]}


def load_llm(path: Path, model: str, manifest: dict[str, ManifestRow],
             prompt_sha: dict[str, str]) -> list[Detection]:
    name = MODEL_NAMES.get(model, model)
    dets = []
    for r in read_records(path):
        row = manifest.get(r.get("file_id"))
        if row is None or r.get("file_sha256") != row.sha256:
            continue
        if r.get("prompt_sha256") != prompt_sha.get(r.get("prompt")):
            continue
        valid = bool(r.get("valid"))
        dets.append(Detection(detector=name, kind="llm", prompt=r["prompt"], run=int(r["run"]),
                              flagged=valid and TARGET[row.arm] in r.get("verdict", []),
                              valid=valid, **_base_fields(row)))
    return dets


def load_tool(path: Path, tool: str, manifest: dict[str, ManifestRow]) -> list[Detection]:
    dets = []
    for r in read_records(path):
        row = manifest.get(r.get("file_id"))
        if row is None or r.get("file_sha256") != row.sha256:
            continue
        ok = bool(r.get("success"))
        dets.append(Detection(detector=TOOL_NAMES.get(tool, tool), kind="tool", prompt="-", run=1,
                              flagged=ok and TARGET[row.arm] in r.get("verdict", []),
                              valid=ok, **_base_fields(row)))
    return dets


def load_mythril_state_access(path: Path, manifest: dict[str, ManifestRow]) -> list[Detection]:
    """Sensitivity variant of Mythril on the reentrancy arm only (see MYTHRIL_STATE_ACCESS_TITLE)."""
    dets = []
    for r in read_records(path):
        row = manifest.get(r.get("file_id"))
        if row is None or row.arm != "reentrancy" or r.get("file_sha256") != row.sha256:
            continue
        ok = bool(r.get("success"))
        hit = any(i.get("title") == MYTHRIL_STATE_ACCESS_TITLE for i in r.get("issues", []))
        dets.append(Detection(detector=TOOL_NAMES["mythril_state_access"], kind="tool", prompt="-",
                              run=1, flagged=ok and hit, valid=ok, **_base_fields(row)))
    return dets


def load_all(results_dir: Path, manifest_rows: list[ManifestRow], prompt_sha: dict[str, str],
             include_mock: bool = False) -> tuple[list[Detection], list[str]]:
    """All scoreable detections and the list of logs they came from."""
    manifest = {r.file_id: r for r in manifest_rows}
    dets, sources = [], []
    for model, path in llm_logs(results_dir, include_mock):
        dets += load_llm(path, model, manifest, prompt_sha)
        sources.append(path.as_posix())
    for tool in ("slither", "mythril"):
        path = Path(results_dir) / tool / "results.jsonl"
        if path.is_file():
            dets += load_tool(path, tool, manifest)
            sources.append(path.as_posix())
            if tool == "mythril":
                dets += load_mythril_state_access(path, manifest)
    return dets, sources


def column_sort_key(column: str) -> tuple:
    """Fixed column order: known LLMs (Sonnet, Haiku, others), generic before version-aware,
    then the tools (Slither, Mythril). Works on the column names written to the CSV files."""
    name, _, prompt = column.partition(" (")
    prompt = prompt.rstrip(")")
    tools = list(TOOL_NAMES.values())
    if name in tools and not prompt:
        return (1, tools.index(name), name, 0)
    models = list(MODEL_NAMES.values())
    prompts = [PROMPT_NAMES["generic"], PROMPT_NAMES["version_aware"]]
    return (0, models.index(name) if name in models else 99, name,
            prompts.index(prompt) if prompt in prompts else 9)


def detector_order(dets: Iterable[Detection]) -> list[str]:
    return sorted({d.column for d in dets}, key=column_sort_key)


# ---------------------------------------------------------------- metrics
def confusion(dets: Iterable[Detection]) -> dict:
    c = {"n": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0, "invalid": 0}
    for d in dets:
        c["n"] += 1
        c["invalid"] += 0 if d.valid else 1
        if d.truth:
            c["tp" if d.flagged else "fn"] += 1
        else:
            c["fp" if d.flagged else "tn"] += 1
    return c


def _ratio(a: int, b: int) -> Optional[float]:
    return a / b if b else None


def metrics(c: dict) -> dict:
    precision = _ratio(c["tp"], c["tp"] + c["fp"])
    recall = _ratio(c["tp"], c["tp"] + c["fn"])
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and precision + recall > 0 else None)
    return {"precision": precision, "recall": recall, "f1": f1,
            "fpr": _ratio(c["fp"], c["fp"] + c["tn"]),
            "accuracy": _ratio(c["tp"] + c["tn"], c["n"])}


def _group(dets: Iterable[Detection], *fields) -> dict[tuple, list[Detection]]:
    groups: dict[tuple, list[Detection]] = defaultdict(list)
    for d in dets:
        groups[tuple(getattr(d, f) if f != "column" else d.column for f in fields)].append(d)
    return groups


def by_state(dets: list[Detection]) -> list[dict]:
    """One row per detector column, arm and state: counts over all runs, and the flag rate."""
    rows = []
    groups = _group(dets, "column", "arm", "state")
    for (col, arm, state), group in sorted(groups.items(), key=lambda kv: (kv[0][1], column_sort_key(kv[0][0]), kv[0][2])):
        c = confusion(group)
        flagged = c["tp"] + c["fp"]
        rows.append({"column": col, "detector": group[0].detector, "prompt": group[0].prompt,
                     "arm": arm, "state": state, "truth": group[0].truth, **c,
                     "flagged": flagged, "flag_rate": flagged / c["n"]})
    return rows


def overall(dets: list[Detection]) -> list[dict]:
    rows = []
    groups = _group(dets, "column", "arm")
    for (col, arm), group in sorted(groups.items(), key=lambda kv: (kv[0][1], column_sort_key(kv[0][0]))):
        c = confusion(group)
        rows.append({"column": col, "detector": group[0].detector, "prompt": group[0].prompt,
                     "arm": arm, "runs": len({d.run for d in group}), **c, **metrics(c)})
    return rows


def majority(dets: list[Detection]) -> dict[tuple, bool]:
    """(column, file_id) -> flagged by the majority of runs (k = 3, so no ties)."""
    out = {}
    for (col, fid), group in _group(dets, "column", "file_id").items():
        out[(col, fid)] = sum(d.flagged for d in group) * 2 > len(group)
    return out


def stability(dets: list[Detection]) -> list[dict]:
    """Share of files whose verdict is identical in every run (LLMs only; tools run once)."""
    rows = []
    groups = _group([d for d in dets if d.kind == "llm"], "column", "arm")
    for (col, arm), group in sorted(groups.items(), key=lambda kv: (kv[0][1], column_sort_key(kv[0][0]))):
        per_file = _group(group, "file_id")
        same = sum(1 for g in per_file.values() if len({(d.flagged, d.valid) for d in g}) == 1)
        rows.append({"column": col, "arm": arm, "files": len(per_file), "identical": same,
                     "share": same / len(per_file), "runs": len({d.run for d in group})})
    return rows


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar test on the discordant counts (binomial, p = 0.5)."""
    if b + c == 0:
        return 1.0
    return float(binomtest(min(b, c), b + c, 0.5, alternative="two-sided").pvalue)


def _paired(correct_a: dict, correct_b: dict) -> dict:
    keys = sorted(set(correct_a) & set(correct_b))
    b = sum(1 for k in keys if correct_a[k] and not correct_b[k])
    c = sum(1 for k in keys if not correct_a[k] and correct_b[k])
    return {"pairs": len(keys), "both_correct": sum(1 for k in keys if correct_a[k] and correct_b[k]),
            "only_first_correct": b, "only_second_correct": c,
            "both_wrong": sum(1 for k in keys if not correct_a[k] and not correct_b[k]),
            "p_value": mcnemar_exact(b, c)}


def columns_in_arm(dets: list[Detection], arm: str) -> list[str]:
    present = {d.column for d in dets if d.arm == arm}
    return [c for c in detector_order(dets) if c in present]


def paired_tests(dets: list[Detection]) -> list[dict]:
    """Exploratory exact McNemar tests on per-file majority correctness:
    state changes per base (overflow), prompt comparison per file, detector comparison per file."""
    info = {d.file_id: d for d in dets}
    correct = {k: v == info[k[1]].truth for k, v in majority(dets).items()}
    cols = {d.column: d for d in dets}

    def select(col, arm, state=None, key="file_id"):
        return {getattr(info[f], key): v for (c, f), v in correct.items()
                if c == col and info[f].arm == arm and (state is None or info[f].state == state)}

    rows = []
    for col in columns_in_arm(dets, "overflow"):
        for s_a, s_b in STATE_PAIRS:
            a, b = select(col, "overflow", s_a, "base_id"), select(col, "overflow", s_b, "base_id")
            if a and b:
                rows.append({"test": "state", "arm": "overflow", "first": f"{col}: {s_a}",
                             "second": f"{col}: {s_b}", **_paired(a, b)})
    for name in sorted({d.detector for d in dets if d.kind == "llm"}):
        gen, va = f"{name} (generic)", f"{name} (version-aware)"
        a, b = select(gen, "overflow"), select(va, "overflow")
        if a and b:
            rows.append({"test": "prompt", "arm": "overflow", "first": gen, "second": va, **_paired(a, b)})
    for arm in ("overflow", "reentrancy"):
        arm_cols = [c for c in columns_in_arm(dets, arm)
                    if cols[c].kind == "tool" or cols[c].prompt == "generic"]
        for i, first in enumerate(arm_cols):
            for second in arm_cols[i + 1:]:
                a, b = select(first, arm), select(second, arm)
                if a and b:
                    rows.append({"test": "detector", "arm": arm, "first": first, "second": second,
                                 **_paired(a, b)})
    return rows


def completeness(dets: list[Detection], manifest_rows: list[ManifestRow], runs: int) -> list[dict]:
    """Expected vs found calls per detector column (flags unfinished runs)."""
    files_per_arm = defaultdict(int)
    for r in manifest_rows:
        files_per_arm[r.arm] += 1
    rows = []
    groups = _group(dets, "column", "arm")
    for (col, arm), group in sorted(groups.items(), key=lambda kv: (kv[0][1], column_sort_key(kv[0][0]))):
        d0 = group[0]
        expected = files_per_arm[arm] * (runs if d0.kind == "llm" else 1)
        rows.append({"column": col, "arm": arm, "expected": expected, "found": len(group),
                     "complete": len(group) == expected})
    return rows


def as_dicts(dets: list[Detection]) -> list[dict]:
    return [{**asdict(d), "column": d.column} for d in dets]
