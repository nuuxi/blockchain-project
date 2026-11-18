"""Tests for protaudit.meta (owner: Member B)."""
import json
from pathlib import Path

from protaudit import meta

ROOT = Path(__file__).resolve().parents[1]


def test_collect_has_required_fields():
    m = meta.collect(ROOT, extra={"step": "test"})
    for key in ("timestamp_utc", "python", "platform", "repo_commit", "packages", "step"):
        assert key in m
    assert m["timestamp_utc"].endswith("Z")
    assert "pydantic" in m["packages"]


def test_missing_package_is_none():
    assert meta.package_versions(("surely-not-installed-pkg-xyz",)) == {"surely-not-installed-pkg-xyz": None}


def test_write_json_roundtrip(tmp_path):
    p = tmp_path / "sub" / "meta.json"
    meta.write_json(p, {"b": 1, "a": 2})
    assert json.loads(p.read_text()) == {"a": 2, "b": 1}


def test_write_json_uses_lf_only(tmp_path):
    p = tmp_path / "m.json"
    meta.write_json(p, {"a": [1, 2]})
    assert b"\r\n" not in p.read_bytes() and p.read_bytes().endswith(b"}\n")
