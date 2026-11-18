"""Tests for protaudit.llm and protaudit.runlog (owner: Member C). No API calls."""
import pytest

from protaudit.config import LLMConfig
from protaudit.llm import MockProvider, Provider, Reply, audit, build_user_message, parse_answer
from protaudit.runlog import append_record, done_keys, pending, read_records, slug


@pytest.mark.parametrize("text,verdict", [
    ('{"verdict": ["none"], "findings": []}', ["none"]),
    ('{"verdict": ["integer_overflow"], "findings": [{"label": "integer_overflow", "function": "f1", "evidence": "x"}]}',
     ["integer_overflow"]),
    ('Here you go:\n```json\n{"verdict": ["reentrancy", "integer_overflow"], "findings": []}\n```',
     ["integer_overflow", "reentrancy"]),
    ('{"verdict": "none", "findings": []}', ["none"]),                 # single string accepted
    ('{"verdict": ["Integer_Overflow"], "findings": []}', ["integer_overflow"]),
])
def test_valid_answers(text, verdict):
    p = parse_answer(text)
    assert p.valid and p.verdict == verdict


@pytest.mark.parametrize("text", [
    "", "no json here", '{"verdict": [], "findings": []}', '{"verdict": ["overflow"]}',
    '{"verdict": ["none", "reentrancy"]}', '{"verdict": ["none"], "findings": [{"label": "dos"}]}',
    '["none"]', '{"verdict": ["none"], "findings": {}}',
])
def test_invalid_answers(text):
    assert not parse_answer(text).valid


def test_reasoning_with_braces_before_the_json():
    text = ("The addition sits inside `unchecked { v1[p1] += p2; }`, so it can wrap.\n"
            "Example payload {not json}.\n\n"
            '{"verdict": ["integer_overflow"], "findings": [{"label": "integer_overflow", '
            '"function": "f1", "evidence": "unchecked { v1 += p1; }"}]}')
    p = parse_answer(text)
    assert p.valid and p.verdict == ["integer_overflow"]
    assert p.findings[0]["evidence"] == "unchecked { v1 += p1; }"


def test_last_verdict_object_wins():
    text = '{"verdict": ["none"], "findings": []}\nOn reflection:\n{"verdict": ["integer_overflow"], "findings": []}'
    assert parse_answer(text).verdict == ["integer_overflow"]


def test_truncated_answer_is_invalid():
    assert not parse_answer('Reasoning... {"verdict": ["integer_overflow"], "findings": [{"label"').valid


def test_findings_mismatch_is_flagged_not_rejected():
    p = parse_answer('{"verdict": ["integer_overflow"], "findings": []}')
    assert p.valid and p.findings_mismatch


def test_user_message_has_no_file_name():
    msg = build_user_message("PROMPT", "pragma solidity ^0.8.0;\ncontract C {}\n")
    assert msg.startswith("PROMPT\n\nSolidity file:\n```solidity\npragma")
    assert ".sol" not in msg


class _Scripted(Provider):
    name = "scripted"

    def __init__(self, answers):
        super().__init__(LLMConfig(provider="mock", model="m", max_tokens=10, temperature=None,
                                   request_timeout_s=1, max_retries_invalid_json=1))
        self.answers = list(answers)
        self.calls = []

    def complete(self, messages):
        self.calls.append(messages)
        return Reply(self.answers.pop(0), "m-2026", "end_turn", 10, 5)


def test_audit_retries_once_then_accepts():
    prov = _Scripted(["sorry", '{"verdict": ["none"], "findings": []}'])
    rec = audit(prov, "P", "contract C {}", max_retries=1)
    assert rec["valid"] and rec["verdict"] == ["none"] and rec["attempts"] == 2
    assert rec["input_tokens"] == 20 and rec["output_tokens"] == 10
    assert len(prov.calls[1]) == 3 and prov.calls[1][1]["role"] == "assistant"


def test_audit_gives_up_after_retry():
    rec = audit(_Scripted(["x", "y"]), "P", "contract C {}", max_retries=1)
    assert not rec["valid"] and rec["verdict"] == [] and rec["attempts"] == 2
    assert len(rec["invalid_reasons"]) == 2 and rec["raw"] == ["x", "y"]


def test_sampling_sent_omits_temperature_when_null():
    cfg = LLMConfig(provider="mock", model="m", max_tokens=1024, temperature=None,
                    request_timeout_s=1, max_retries_invalid_json=1)
    assert MockProvider(cfg).sampling_sent() == {"max_tokens": 1024}
    cfg0 = cfg.model_copy(update={"temperature": 0.0})
    assert MockProvider(cfg0).sampling_sent() == {"max_tokens": 1024, "temperature": 0.0}


def test_mock_applies_the_shallow_rule():
    cfg = LLMConfig(provider="mock", model="m", max_tokens=10, temperature=None,
                    request_timeout_s=1, max_retries_invalid_json=0)
    prov = MockProvider(cfg)
    raw = audit(prov, "P", "contract C { function f1(uint p1) public { v1 += p1; } }", 0)
    safe = audit(prov, "P", "contract C { function f1(uint p1) public { v1 = v1.add(p1); } }", 0)
    assert raw["verdict"] == ["integer_overflow"] and safe["verdict"] == ["none"]


def test_runlog_append_resume(tmp_path):
    p = tmp_path / "r" / "log.jsonl"
    append_record(p, {"file_id": "a", "prompt": "g", "run": 1, "x": "é"})
    append_record(p, {"file_id": "a", "prompt": "g", "run": 2})
    recs = read_records(p)
    assert len(recs) == 2 and recs[0]["x"] == "é"
    key = ("file_id", "prompt", "run")
    items = [{"file_id": "a", "prompt": "g", "run": r} for r in (1, 2, 3)]
    assert [i["run"] for i in pending(items, done_keys(recs, key), key)] == [3]
    assert b"\r\n" not in p.read_bytes()


def test_runlog_rejects_corrupt_line(tmp_path):
    p = tmp_path / "log.jsonl"
    p.write_text('{"a": 1}\nnot json\n', encoding="utf-8")
    with pytest.raises(ValueError):
        read_records(p)


def test_slug():
    assert slug("claude-sonnet-5-5") == "claude-sonnet-5-5"
    assert slug("org/model:1") == "org_model_1"
