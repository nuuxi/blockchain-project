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
