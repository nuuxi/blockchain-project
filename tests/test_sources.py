"""Tests for protaudit.sources with a local git repository (owner: Member A). No network needed."""
import shutil
import subprocess

import pytest

from protaudit.config import SourceRepo
from protaudit.sources import fetch_source, read_lock, write_lock

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _git(args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


@pytest.fixture()
def upstream(tmp_path):
    repo = tmp_path / "upstream"
    (repo / "dataset").mkdir(parents=True)
    _git(["init", "-q"], repo)
    _git(["config", "user.email", "t@example.com"], repo)
    _git(["config", "user.name", "t"], repo)
    (repo / "dataset" / "a.sol").write_bytes(b"pragma solidity ^0.4.24;\ncontract A {}\n")
    _git(["add", "-A"], repo)
    _git(["commit", "-qm", "first"], repo)
    first = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True,
                           text=True, check=True).stdout.strip()
    (repo / "dataset" / "a.sol").write_bytes(b"pragma solidity ^0.4.24;\ncontract B {}\n")
    _git(["commit", "-qam", "second"], repo)
    return repo, first


def _src(url, ref=None):
    return SourceRepo(url=str(url), ref=ref, subdir="dataset", role="test")


def test_fetch_pins_requested_commit(tmp_path, upstream):
    repo, first = upstream
    dest = tmp_path / "raw" / "s"
    commit = fetch_source("s", _src(repo, ref=first[:7]), dest, locked_commit=None)
    assert commit == first
    assert b"contract A" in (dest / "dataset" / "a.sol").read_bytes()


def test_fetch_follows_lock_and_keeps_lf(tmp_path, upstream):
    repo, first = upstream
    dest = tmp_path / "raw" / "s"
    fetch_source("s", _src(repo), dest, locked_commit=None)            # HEAD = second commit
    commit = fetch_source("s", _src(repo), dest, locked_commit=first)  # lock moves it back
    assert commit == first
    assert b"\r\n" not in (dest / "dataset" / "a.sol").read_bytes()


def test_fetch_rejects_ref_mismatch(tmp_path, upstream):
    repo, first = upstream
    with pytest.raises(RuntimeError):
        fetch_source("s", _src(repo, ref="0000000"), tmp_path / "raw" / "s", locked_commit=None)


def test_lock_roundtrip(tmp_path):
    p = tmp_path / "data" / "SOURCES.lock.json"
    assert read_lock(p) == {}
    write_lock(p, {"s": {"commit": "abc", "url": "u"}})
    assert read_lock(p) == {"s": {"commit": "abc", "url": "u"}}
    assert b"\r\n" not in p.read_bytes()
