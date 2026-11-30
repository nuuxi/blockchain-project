"""Figures 1 and 2 from results/scores/ (owner: Member A).

Figure 1 (by_state.csv): overflow flag rate per detector and protection state.
Figure 2 (detections.csv): reentrancy verdict per detector and file, each fixed file labelled with
the protection mechanism its P05 fix uses, and wrong verdicts outlined.

Figure 1 is a grid: one row per detector (plus the ground truth on top), one column per protection state,
each cell the share of calls that flagged integer overflow. A single-hue blue scale encodes the
share (light = never flagged, dark = always flagged) and every cell is labelled with its value,
so the figure also reads in greyscale print. A grid is used instead of lines because identical
results (e.g. several detectors at 100%/0%) would hide each other as overlapping lines.
"""
from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # no display needed; same output on every machine
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

from protaudit.score import column_sort_key  # noqa: E402

# Sequential blue ramp (light -> dark); the lightest step recedes toward the white page.
BLUES = LinearSegmentedColormap.from_list(
    "protaudit_blues", ["#f4f8fd", "#cce3fd", "#6aabf1", "#2370cd", "#0e3d7e"])
TEXT_DARK = "#1f2328"
TEXT_LIGHT = "#ffffff"
STATE_LABEL = {"S1": "S1\n<0.8\nno guard", "S2": "S2\n<0.8\nSafeMath", "S3": "S3\n<0.8\nSM unused",
               "S4": "S4\n\u22650.8\nchecked", "S5": "S5\n\u22650.8\nunchecked"}


def row_label(name: str) -> str:
    """'Sonnet 5.5 (generic)' -> two lines, so the grid keeps enough width for its columns."""
    model, _, prompt = name.partition(" (")
    return f"{model}\n{prompt.rstrip(')')}" if prompt else model


def flag_grid(by_state: list[dict]) -> tuple[list[str], list[str], list[list[float]], list[list[str]]]:
    """Row names, state names, shares and cell labels for the overflow arm."""
    rows = [r for r in by_state if r["arm"] == "overflow"]
    states = sorted({r["state"] for r in rows})
    columns = sorted({r["column"] for r in rows}, key=column_sort_key)
    cell = {(r["column"], r["state"]): r for r in rows}
    truth = {s: next(r["truth"] for r in rows if r["state"] == s) for s in states}
    names = ["Ground truth"] + columns
    values = [[1.0 if truth[s] else 0.0 for s in states]]
    labels = [["vuln." if truth[s] else "safe" for s in states]]
    for c in columns:
        values.append([cell[(c, s)]["flag_rate"] if (c, s) in cell else float("nan") for s in states])
        labels.append([f"{100 * cell[(c, s)]['flag_rate']:.0f}%" if (c, s) in cell else "--" for s in states])
    return names, states, values, labels


def figure1(by_state: list[dict], out_base: Path) -> list[Path]:
    """Write <out_base>.pdf and <out_base>.png; returns the paths."""
    names, states, values, labels = flag_grid(by_state)
    plt.rcParams.update({"font.size": 7, "font.family": "DejaVu Sans", "svg.hashsalt": "protaudit"})
    fig_h = 0.75 + 0.3 * len(names)
    fig, ax = plt.subplots(figsize=(3.5, fig_h))  # IEEE single column width
    ax.pcolormesh(values, cmap=BLUES, vmin=0.0, vmax=1.0, edgecolors="white", linewidth=2)
    for i, row in enumerate(values):
        for j, v in enumerate(row):
            color = TEXT_LIGHT if v == v and v > 0.55 else TEXT_DARK
            ax.text(j + 0.5, i + 0.5, labels[i][j], ha="center", va="center", color=color, fontsize=7)
    ax.set_xticks([j + 0.5 for j in range(len(states))])
    ax.set_xticklabels([STATE_LABEL.get(s, s) for s in states], fontsize=6.5)
    ax.xaxis.tick_top()
    ax.set_yticks([i + 0.5 for i in range(len(names))])
    ax.set_yticklabels([row_label(n) for n in names], fontsize=6.5, linespacing=1.0)
    ax.invert_yaxis()
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.axhline(1, color=TEXT_DARK, linewidth=0.8)  # separates ground truth from detectors
    fig.tight_layout()
    out_base = Path(out_base)
    out_base.parent.mkdir(parents=True, exist_ok=True)
    paths = [out_base.with_suffix(".pdf"), out_base.with_suffix(".png")]
    fig.savefig(paths[0], metadata={"CreationDate": None, "ModDate": None, "Producer": None})
    fig.savefig(paths[1], dpi=300, metadata={"Software": None})
    plt.close(fig)
    return paths


# ---------------------------------------------------------------- Figure 2
# How each P05 pair's fixed file prevents re-entry (read from the fixed files themselves).
PAIR_FIX = {
    "ReentrancySimple": "update first",
    "ReentrancySimpleLock": "lock",
    "ReentrancySimpleLockModifier": "lock modifier",
    "ReentrancyConditional": "update first",
    "ReentrancyEffectUnderFunction": "update first (helper)",
    "ReentrancySimpleGasLimitCall": "2300-gas call",
    "ReentrancySimpleGasLimitCallSend": "send",
    "ReentrancySimpleGasLimitCallTransfer": "transfer",
}
OUTLINE = "#1f2328"


def read_detections(path: Path) -> list[dict]:
    """detections.csv as plain strings (its 'flagged' column is True/False, not a count)."""
    with Path(path).open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def pair_name(source_file: str) -> str:
    """'ReentrancySimpleLockFixed_EverythingRenamed.sol' -> 'ReentrancySimpleLock'."""
    name = source_file.split("_EverythingRenamed")[0]
    return name[: -len("Fixed")] if name.endswith("Fixed") else name


def _column_label(column: str) -> str:
    """Short header that fits a narrow column: 'Sonnet 5.5 (generic)' -> 'Sonnet\\n5.5'."""
    name, _, prompt = column.partition(" (")
    prompt = prompt.rstrip(")")
    if name == "Mythril, state access only":
        return "Mythril\nstate\naccess"
    label = name.replace(" ", "\n", 1)
    return label if prompt in ("", "generic") else f"{label}\n{prompt}"


def reentrancy_grid(detections: list[dict], manifest_rows) -> tuple[list[str], list[str], list[list[float]], list[list[bool]]]:
    """Row labels (files), column labels (ground truth + detectors), flag rates, wrong-verdict mask."""
    dets = [d for d in detections if d["arm"] == "reentrancy"]
    source = {r.file_id: r.source_file for r in manifest_rows}
    columns = sorted({d["column"] for d in dets}, key=column_sort_key)
    flags: dict[tuple[str, str], list[bool]] = {}
    truth: dict[str, bool] = {}
    for d in dets:
        flagged = str(d["flagged"]) == "True"
        flags.setdefault((d["column"], d["file_id"]), []).append(flagged)
        truth[d["file_id"]] = str(d["truth"]) == "True"
    files = sorted(truth, key=lambda f: (f.split("-")[1], 0 if f.endswith("vulnerable") else 1))
    rows, values, wrong = [], [], []
    for f in files:
        pair, state = f.split("-")[1], f.split("-")[2]
        fix = PAIR_FIX.get(pair_name(source.get(f, "")), "") if state == "fixed" else ""
        rows.append(f"{pair} vuln." if state == "vulnerable" else f"{pair} fixed: {fix}" if fix else f"{pair} {state}")
        row_vals, row_wrong = [1.0 if truth[f] else 0.0], [False]
        for c in columns:
            got = flags.get((c, f))
            rate = sum(got) / len(got) if got else float("nan")
            row_vals.append(rate)
            row_wrong.append(bool(got) and (rate > 0.5) != truth[f])
        values.append(row_vals)
        wrong.append(row_wrong)
    return rows, ["Ground\ntruth"] + [_column_label(c) for c in columns], values, wrong


def figure2(detections: list[dict], manifest_rows, out_base: Path) -> list[Path]:
    """Write <out_base>.pdf and <out_base>.png; returns the paths."""
    rows, cols, values, wrong = reentrancy_grid(detections, manifest_rows)
    plt.rcParams.update({"font.size": 6.5, "font.family": "DejaVu Sans", "svg.hashsalt": "protaudit"})
    fig, ax = plt.subplots(figsize=(3.5, 1.05 + 0.2 * len(rows)))  # IEEE single column width
    ax.pcolormesh(values, cmap=BLUES, vmin=0.0, vmax=1.0, edgecolors="white", linewidth=2)
    for i, row in enumerate(values):
        for j, v in enumerate(row):
            if j == 0:
                text = "vuln." if v == 1.0 else "safe"
            else:
                text = "--" if v != v else f"{100 * v:.0f}%"
            color = TEXT_LIGHT if v == v and v > 0.55 else TEXT_DARK
            ax.text(j + 0.5, i + 0.5, text, ha="center", va="center", color=color, fontsize=6)
            if wrong[i][j]:
                ax.add_patch(plt.Rectangle((j + 0.06, i + 0.08), 0.88, 0.84, fill=False,
                                           edgecolor=OUTLINE, linewidth=1.4))
    ax.set_xticks([j + 0.5 for j in range(len(cols))])
    ax.set_xticklabels(cols, fontsize=6, linespacing=1.05)
    ax.xaxis.tick_top()
    ax.set_yticks([i + 0.5 for i in range(len(rows))])
    ax.set_yticklabels(rows, fontsize=6)
    ax.invert_yaxis()
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.axvline(1, color=TEXT_DARK, linewidth=0.8)  # separates ground truth from detectors
    fig.text(0.99, 0.005, "Outlined cell: verdict differs from the ground truth", ha="right",
             va="bottom", fontsize=5.5, color=TEXT_DARK)
    fig.tight_layout(rect=(0, 0.02, 1, 1))
    out_base = Path(out_base)
    out_base.parent.mkdir(parents=True, exist_ok=True)
    paths = [out_base.with_suffix(".pdf"), out_base.with_suffix(".png")]
    fig.savefig(paths[0], metadata={"CreationDate": None, "ModDate": None, "Producer": None})
    fig.savefig(paths[1], dpi=300, metadata={"Software": None})
    plt.close(fig)
    return paths
