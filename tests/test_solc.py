"""Tests for protaudit.solc (owner: Member B)."""
import pytest

from protaudit.config import load_config
from protaudit.solc import pragma_of, satisfies, select_version, version_for_source


@pytest.mark.parametrize("expr,expected", [
    ("^0.4.10", "0.4.26"),          # SmartBugs style: highest 0.4.x
    ("^0.4.24", "0.4.26"),
    ("0.4.25", "0.4.25"),           # exact pragma
    ("0.8.29", "0.8.29"),           # P05 pairs
    ("^0.8.0", "0.8.29"),           # highest known 0.8.x when nothing is preferred
    (">=0.4.22 <0.6.0", "0.5.17"),
    (">= 0.5.0 < 0.7.0", "0.6.12"),
    ("~0.6.2", "0.6.12"),
])
def test_highest_matching(expr, expected):
    assert select_version(expr) == expected


def test_preferred_version_used_only_when_it_satisfies():
    assert select_version("^0.8.0", preferred="0.8.24") == "0.8.24"
    assert select_version("0.8.29", preferred="0.8.24") == "0.8.29"
    assert select_version("^0.4.18", preferred="0.8.24") == "0.4.26"


def test_post08_version_from_config_satisfies_post08_pragma():
    post08 = load_config(apply_env=False).tools.solc.post08_version
    assert satisfies(tuple(int(x) for x in post08.split(".")), "^0.8.0")


def test_pragma_of_and_version_for_source():
    src = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\ncontract C {}\n"
    assert pragma_of(src) == "^0.8.0"
    assert version_for_source(src, "0.8.24") == "0.8.24"
    assert version_for_source("pragma solidity ^0.4.15;\ncontract C {}") == "0.4.26"


@pytest.mark.parametrize("bad", ["^0.4.10 || ^0.5.0", "latest"])
def test_unsupported_pragmas_raise(bad):
    with pytest.raises(ValueError):
        select_version(bad)


def test_no_pragma_raises():
    with pytest.raises(ValueError):
        pragma_of("contract C {}")
