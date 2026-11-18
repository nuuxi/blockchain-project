"""Tests for protaudit.report (owner: Member B)."""
import csv

from protaudit.report import (fmt, read_csv, table1_latex, table1_markdown, table2_latex,
                              table2_markdown)

TRUTH = {"S1": True, "S2": False, "S3": True, "S4": False, "S5": True}


def _by_state():
    rows = []
    for col in ("Mythril", "Sonnet 5.5 (generic)"):
        n = 11 if col == "Mythril" else 33
        for s, t in TRUTH.items():
            flagged = n if t else (2 if col == "Mythril" and s == "S4" else 0)
            rows.append({"column": col, "arm": "overflow", "state": s, "truth": t, "n": n,
                         "flagged": flagged, "flag_rate": flagged / n})
    return rows


def _overall():
    return [
        {"column": "Sonnet 5.5 (generic)", "arm": "overflow", "tp": 99, "fp": 0, "tn": 66, "fn": 0,
         "precision": 1.0, "recall": 1.0, "f1": 1.0, "fpr": 0.0},
        {"column": "Mythril", "arm": "overflow", "tp": 33, "fp": 2, "tn": 20, "fn": 0,
         "precision": 33 / 35, "recall": 1.0, "f1": 66 / 68, "fpr": 2 / 22},
        {"column": "Slither", "arm": "reentrancy", "tp": 8, "fp": 3, "tn": 5, "fn": 0,
         "precision": 8 / 11, "recall": 1.0, "f1": 16 / 19, "fpr": 3 / 8},
        {"column": "Sonnet 5.5 (generic)", "arm": "reentrancy", "tp": 24, "fp": 0, "tn": 24, "fn": 0,
         "precision": 1.0, "recall": 1.0, "f1": 1.0, "fpr": 0.0},
        {"column": "Mythril", "arm": "reentrancy", "tp": 0, "fp": 0, "tn": 8, "fn": 8,
         "precision": None, "recall": 0.0, "f1": None, "fpr": 0.0},
    ]


def test_table1_contents_and_order():
    tex = table1_latex(_by_state(), _overall())
    assert tex.index("Sonnet 5.5") < tex.index("Mythril")              # LLMs before tools
    assert "33/33" in tex and "2/11" in tex and "0.09" in tex            # Mythril S4 FPs and FPR
    assert "\\begin{table*}" in tex and "\\label{tab:overflow}" in tex
    assert "\\resizebox{\\textwidth}{!}{%" in tex and "\\end{tabular}}" in tex
    md = table1_markdown(_by_state(), _overall())
    assert md.splitlines()[0].startswith("| State | Label | Sonnet 5.5 (generic) | Mythril |")
    assert "| S4 0.8, checked | safe | 0/33 | 2/11 |" in md


def test_table2_contents_and_order():
    tex = table2_latex(_overall())
    body = [l for l in tex.splitlines() if l.endswith("\\\\") and "&" in l][1:]
    assert [l.split(" & ")[0] for l in body] == ["Sonnet 5.5", "Slither", "Mythril"]
    assert "Slither & 8 & 3 & 5 & 0 & 0.73 & 1.00 & 0.84 & 0.38" in tex
    assert "\\resizebox{\\columnwidth}{!}{%" in tex and "\\end{tabular}}" in tex
    assert "Mythril & 0 & 0 & 8 & 8 & -- & 0.00 & -- & 0.00" in tex
    assert "| Slither | 8 | 3 | 5 | 0 | 0.73 | 1.00 | 0.84 | 0.38 |" in table2_markdown(_overall())


def test_read_csv_types(tmp_path):
    p = tmp_path / "o.csv"
    with p.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["column", "arm", "tp", "precision", "truth"])
        w.writeheader()
        w.writerow({"column": "Mythril", "arm": "reentrancy", "tp": "0", "precision": "", "truth": "False"})
    r = read_csv(p)[0]
    assert r["tp"] == 0 and r["precision"] is None and r["truth"] is False
    assert fmt(None) == "--" and fmt(0.375) == "0.38" and fmt(0.625) == "0.63"
    assert fmt(8 / 13) == "0.62" and fmt(1.0) == "1.00" and fmt(0.0) == "0.00" and fmt(0.0625, 3) == "0.063"
