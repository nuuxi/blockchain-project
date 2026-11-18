"""Checks on the 11 real base specifications (owner: Member A).

Spec-only checks always run. Checks that need the SmartBugs files are skipped until
scripts/fetch_data.py has been run.
"""

import pytest

from protaudit.config import load_config
from protaudit.manifest import read_text_lf
from protaudit.neutralise import banned_words, leftover_names, unexpected_identifiers
from protaudit.sources import smartbugs_file
from protaudit.variants import (ALLOWED_MEMBERS, NEUTRAL_NAME_RE, SOLIDITY_KEYWORDS,
                                arithmetic_lines, build_base, check_source, load_spec,
                                without_library)

CFG = load_config(apply_env=False)
SPECS = sorted(CFG.path("bases").glob("b*.yaml"))
EXCLUDED = {"integer_overflow_benign_1.sol", "overflow_single_tx.sol", "BECToken.sol",
            "insecure_transfer.sol"}


def test_eleven_bases_with_unique_sources():
    specs = [load_spec(p) for p in SPECS]
    assert len(specs) == 11
    assert [s.base_id for s in specs] == [p.stem for p in SPECS]
    sources = [s.source for s in specs]
    assert len(set(sources)) == 11
    assert not EXCLUDED & set(sources)


@pytest.mark.parametrize("spec_path", SPECS, ids=[p.stem for p in SPECS])
def test_base_builds_neutral_states(spec_path):
    spec = load_spec(spec_path)
    raw_path = smartbugs_file(CFG, spec.source)
    if not raw_path.is_file():
        pytest.skip("SmartBugs files not fetched (run scripts/fetch_data.py)")
    raw = read_text_lf(raw_path)
    assert check_source(spec, raw) == []
    out = build_base(spec, raw, CFG.states)
    n_labelled = len(spec.labelled_lines)

    for state, text in out.items():
        assert banned_words(text) == [], state
        assert leftover_names(without_library(text), spec.rename) == [], state
        assert unexpected_identifiers(text, NEUTRAL_NAME_RE, SOLIDITY_KEYWORDS, ALLOWED_MEMBERS) == [], state

    assert "pragma solidity ^0.8.0;" not in out["S1"]
    assert all("pragma solidity ^0.8.0;" in out[s] for s in ("S4", "S5"))
    # S2: no raw arithmetic left outside the SafeMath library
    assert arithmetic_lines(without_library(out["S2"])) == []
    # S3: exactly the labelled operations are raw
    assert len(arithmetic_lines(without_library(out["S3"]))) == n_labelled
    # S4 and S5 differ only on the labelled lines, which S5 wraps in unchecked
    s4, s5 = out["S4"].split("\n"), out["S5"].split("\n")
    assert len(s4) == len(s5)
    changed = [b for a, b in zip(s4, s5) if a != b]
    assert len(changed) == n_labelled
    assert all(line.strip().startswith("unchecked {") for line in changed)
    assert "unchecked" not in out["S4"]
