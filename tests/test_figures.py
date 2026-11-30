"""Tests for protaudit.figures (owner: Member A)."""
from protaudit.figures import figure1, flag_grid, row_label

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


def test_figure_grid_and_files(tmp_path):
    names, states, values, labels = flag_grid(_by_state())
    assert names == ["Ground truth", "Sonnet 5.5 (generic)", "Mythril"]
    assert states == ["S1", "S2", "S3", "S4", "S5"]
    assert values[0] == [1.0, 0.0, 1.0, 0.0, 1.0] and labels[2][3] == "18%"
    assert row_label("Haiku 5.5 (version-aware)") == "Haiku 5.5\nversion-aware"
    paths = figure1(_by_state(), tmp_path / "fig")
    assert [p.suffix for p in paths] == [".pdf", ".png"]
    assert all(p.stat().st_size > 1000 for p in paths)
    first = paths[0].read_bytes()
    figure1(_by_state(), tmp_path / "fig")
    assert paths[0].read_bytes() == first                                  # deterministic PDF


def _manifest():
    from protaudit.manifest import ManifestRow
    rows = []
    for pair, name in (("r01", "ReentrancySimple"), ("r02", "ReentrancySimpleLock")):
        for state, suffix, label in (("vulnerable", "", "reentrancy"), ("fixed", "Fixed", "none")):
            rows.append(ManifestRow(
                file_id=f"re-{pair}-{state}", arm="reentrancy", base_id=pair,
                source_file=f"{name}{suffix}_EverythingRenamed.sol", state=state, label=label,
                era="post08", protection="p05_pair", solc_version="0.8.29",
                path=f"data/build/reentrancy/{pair}_{state}.sol", sha256="0" * 64,
                labelled_functions="", n_lines=10))
    return rows


def _detections():
    out = []
    for fid, truth in (("re-r01-vulnerable", True), ("re-r01-fixed", False),
                       ("re-r02-vulnerable", True), ("re-r02-fixed", False)):
        for run in (1, 2, 3):   # LLM right every time, except one of three runs on r02-fixed
            flagged = truth or (fid == "re-r02-fixed" and run == 1)
            out.append({"column": "Sonnet 5.5 (generic)", "arm": "reentrancy", "file_id": fid,
                        "truth": str(truth), "flagged": str(flagged)})
        out.append({"column": "Slither", "arm": "reentrancy", "file_id": fid, "truth": str(truth),
                    "flagged": str(truth or fid == "re-r02-fixed")})
    out.append({"column": "Sonnet 5.5 (generic)", "arm": "overflow", "file_id": "ov-b02-S1",
                "truth": "True", "flagged": "True"})                      # other arm: ignored
    return out


def test_pair_name_and_fix_labels():
    from protaudit.figures import PAIR_FIX, pair_name
    assert pair_name("ReentrancySimpleLockFixed_EverythingRenamed.sol") == "ReentrancySimpleLock"
    assert pair_name("ReentrancySimple_EverythingRenamed.sol") == "ReentrancySimple"
    assert len(PAIR_FIX) == 8 and PAIR_FIX["ReentrancySimpleGasLimitCallTransfer"] == "transfer"


def test_reentrancy_grid_rows_columns_and_errors():
    from protaudit.figures import reentrancy_grid
    rows, cols, values, wrong = reentrancy_grid(_detections(), _manifest())
    assert rows == ["r01 vuln.", "r01 fixed: update first", "r02 vuln.", "r02 fixed: lock"]
    assert cols == ["Ground\ntruth", "Sonnet\n5.5", "Slither"]
    assert values[3][0] == 0.0 and abs(values[3][1] - 1 / 3) < 1e-9 and values[3][2] == 1.0
    assert wrong[3] == [False, False, True]            # 1 of 3 runs is not a majority error
    assert not any(wrong[i][j] for i in range(3) for j in range(3))


def test_figure2_files_are_deterministic(tmp_path):
    from protaudit.figures import figure2
    paths = figure2(_detections(), _manifest(), tmp_path / "fig2")
    assert [p.suffix for p in paths] == [".pdf", ".png"] and all(p.stat().st_size > 1000 for p in paths)
    first = paths[0].read_bytes()
    figure2(_detections(), _manifest(), tmp_path / "fig2")
    assert paths[0].read_bytes() == first


def test_read_detections_keeps_flags_as_text(tmp_path):
    from protaudit.figures import read_detections
    p = tmp_path / "d.csv"
    p.write_text("column,arm,file_id,truth,flagged\nSlither,reentrancy,re-r01-fixed,False,True\n",
                 encoding="utf-8")
    assert read_detections(p)[0]["flagged"] == "True"
