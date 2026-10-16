"""The five-state label table must match the Stage 3 proposal (owner: Member A)."""
from protaudit.config import load_config

EXPECTED = {
    "S1": ("pre08", "none", "integer_overflow"),
    "S2": ("pre08", "safemath_applied", "none"),
    "S3": ("pre08", "safemath_present_not_applied", "integer_overflow"),
    "S4": ("post08", "checked", "none"),
    "S5": ("post08", "unchecked", "integer_overflow"),
}


def test_state_table_is_the_proposal_table():
    states = load_config(apply_env=False).states
    got = {k: (v.era, v.protection, v.label) for k, v in states.states.items()}
    assert got == EXPECTED


def test_fallback_is_the_version_contrast():
    states = load_config(apply_env=False).states
    assert states.fallback_states == ["S1", "S4", "S5"]
    assert states.min_complete_bases_for_full_design == 8


def test_three_vulnerable_two_safe():
    labels = [v.label for v in load_config(apply_env=False).states.states.values()]
    assert labels.count("integer_overflow") == 3 and labels.count("none") == 2
