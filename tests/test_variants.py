"""Builder tests on the team's own demo contract (owner: Member A). Runs in a clean clone."""
from pathlib import Path

import pytest

from protaudit.config import load_config
from protaudit.manifest import read_text_lf
from protaudit.variants import (SAFEMATH_LIBRARY, BaseSpec, arithmetic_lines, build_base,
                                check_source, header_labelled_lines, labelled_functions, load_spec,
                                without_library)

FIX = Path(__file__).parent / "fixtures"

S1 = """pragma solidity ^0.4.24;

contract C {
    uint public v1;
    uint public v2;

    function f1(uint p1) public {
        v1 += p1;
        v2 = v2 + 1;
    }

    function f2() public {
        v1 = 0;
    }
}
"""

S4 = S1.replace("^0.4.24", "^0.8.0")
S5 = S4.replace("        v1 += p1;", "        unchecked { v1 += p1; }")


@pytest.fixture(scope="module")
def demo():
    spec = load_spec(FIX / "demo.yaml")
    raw = read_text_lf(FIX / "demo_counter.sol")
    return spec, raw, build_base(spec, raw, load_config(apply_env=False).states)


def test_demo_spec_matches_source(demo):
    spec, raw, _ = demo
    assert check_source(spec, raw) == []
    assert header_labelled_lines(raw) == [14]
    assert arithmetic_lines(raw) == [14, 15]
    assert labelled_functions(spec, raw) == ["f1"]


def test_s1_s4_s5_exact(demo):
    _, _, out = demo
    assert out["S1"] == S1
    assert out["S4"] == S4
    assert out["S5"] == S5


def test_s2_routes_every_operation_through_safemath(demo):
    _, _, out = demo
    s2 = out["S2"]
    assert SAFEMATH_LIBRARY in s2 and "using SafeMath for uint256;" in s2
    body = without_library(s2)
    assert "v1 = v1.add(p1);" in body and "v2 = v2.add(1);" in body
    assert arithmetic_lines(body) == []


def test_s3_leaves_only_the_labelled_operation_unprotected(demo):
    _, _, out = demo
    body = without_library(out["S3"])
    assert "v1 += p1;" in body and "v2 = v2.add(1);" in body
    assert len(arithmetic_lines(body)) == 1


def test_no_hints_left(demo):
    _, _, out = demo
    for text in out.values():
        for word in ("Demo", "total", "calls", "bump", "amount", "report", "vulnerable"):
            assert word not in text


def test_spec_rejects_mismatched_labels():
    with pytest.raises(Exception):
        BaseSpec(base_id="b98", source="x.sol", sha256="0" * 64, labelled_lines=[3],
                 contract_line=1, rename={}, ops=[{"line": 4, "labelled": True, "safemath": "a = a.add(b);"}])


def test_spec_rejects_non_neutral_names():
    with pytest.raises(Exception):
        BaseSpec(base_id="b98", source="x.sol", sha256="0" * 64, labelled_lines=[4],
                 contract_line=1, rename={"count": "counter"},
                 ops=[{"line": 4, "labelled": True, "safemath": "a = a.add(b);"}])


def test_check_source_detects_wrong_hash_and_unlisted_arithmetic(demo):
    spec, raw, _ = demo
    edited = raw.replace("total = 0;", "total = total - 1;")
    problems = check_source(spec, edited)
    assert any("SHA-256" in p for p in problems)
    assert any("not listed in ops" in p for p in problems)
