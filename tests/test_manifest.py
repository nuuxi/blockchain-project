"""Tests for protaudit.manifest (owner: Member C)."""
import pytest

from protaudit.manifest import (COLUMNS, ManifestRow, base_of, check_files, overflow_rows,
                                read_manifest, sha256_file, sha256_text, write_manifest,
                                write_text_lf)


def _row(**kw):
    base = dict(file_id="ov-b01-S1", arm="overflow", base_id="b01", source_file="x.sol", state="S1",
                label="integer_overflow", era="pre08", protection="none", solc_version="0.4.26",
                path="data/build/overflow/b01_S1.sol", sha256="0" * 64, labelled_functions="f1",
                n_lines=10)
    base.update(kw)
    return ManifestRow(**base)


def test_hash_ignores_line_endings():
    assert sha256_text("a\r\nb\r\n") == sha256_text("a\nb\n")


def test_write_text_lf_writes_lf_only(tmp_path):
    p = tmp_path / "a" / "f.sol"
    write_text_lf(p, "x\r\ny\n")
    assert p.read_bytes() == b"x\ny\n"
    assert sha256_file(p) == sha256_text("x\ny\n")


def test_manifest_roundtrip_is_sorted(tmp_path):
    rows = [_row(file_id="ov-b02-S1", base_id="b02"), _row()]
    p = tmp_path / "manifest.csv"
    write_manifest(rows, p)
    assert p.read_text(encoding="utf-8").splitlines()[0] == ",".join(COLUMNS)
    back = read_manifest(p)
    assert [r.file_id for r in back] == ["ov-b01-S1", "ov-b02-S1"]
    assert back[1] == rows[0]


def test_duplicate_ids_rejected(tmp_path):
    with pytest.raises(ValueError):
        write_manifest([_row(), _row()], tmp_path / "m.csv")


@pytest.mark.parametrize("kw", [
    {"state": "vulnerable"},                                        # wrong state for overflow arm
    {"label": "reentrancy"},                                        # wrong label for overflow arm
    {"arm": "reentrancy", "file_id": "re-r01-fixed", "state": "fixed", "label": "reentrancy"},
    {"path": "data\\build\\x.sol"},                                 # Windows separators
    {"sha256": "abc"},
])
def test_inconsistent_rows_rejected(kw):
    with pytest.raises(Exception):
        _row(**kw)


def test_check_files_reports_missing_and_changed(tmp_path):
    write_text_lf(tmp_path / "data/build/overflow/b01_S1.sol", "hello\n")
    ok = _row(sha256=sha256_text("hello\n"))
    changed = _row(file_id="ov-b01-S2", state="S2", label="none", sha256=sha256_text("other\n"),
                   path="data/build/overflow/b01_S1.sol")
    missing = _row(file_id="ov-b01-S3", state="S3", path="data/build/overflow/nope.sol")
    problems = check_files([ok, changed, missing], tmp_path)
    assert len(problems) == 2
    assert any("SHA-256" in p for p in problems) and any("missing" in p for p in problems)


def test_overflow_rows_and_base_of():
    rows = [_row(), _row(file_id="ov-b01-S2", state="S2", label="none"),
            _row(file_id="re-r01-fixed", arm="reentrancy", state="fixed", label="none", era="post08")]
    assert [r.state for r in overflow_rows(rows)] == ["S1", "S2"]
    assert [r.state for r in overflow_rows(rows, ["S1"])] == ["S1"]
    assert base_of("ov-b07-S5") == "b07" and base_of("re-r01-fixed") is None
