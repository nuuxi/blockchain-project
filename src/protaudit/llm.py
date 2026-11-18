"""LLM auditor: build the request, call the provider, parse and validate the JSON verdict
(owner: Member C).

Providers:
  anthropic  Claude API (key in ANTHROPIC_API_KEY, read from .env)
  openai     OpenAI API (key in OPENAI_API_KEY)
  mock       offline stand-in for tests and dry runs; never used for paper numbers
The request actually sent (model, max_tokens, temperature if sent) is stored with every answer.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from protaudit.config import LLMConfig

VULN_LABELS = ("reentrancy", "integer_overflow")
ALL_LABELS = VULN_LABELS + ("none",)
RETRY_MESSAGE = ("Your answer was not one valid JSON object in the required form. "
                 "Answer again with only the JSON object.")


def build_user_message(prompt_text: str, source: str) -> str:
    """Prompt followed by the contract. The file name is never sent."""
    return f"{prompt_text.rstrip()}\n\nSolidity file:\n```solidity\n{source.rstrip()}\n```\n"


# ---------------------------------------------------------------- parsing
@dataclass
class Parsed:
    valid: bool
    verdict: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    problem: Optional[str] = None
    findings_mismatch: bool = False


def _extract_json(text: str) -> Optional[str]:
    """The last JSON object in the answer that has a "verdict" key.

    Answers often explain their reasoning before the JSON, and the reasoning may itself contain
    braces (e.g. `unchecked { ... }`), so every '{' is tried as a start, from the end backwards.
    """
    text = (text or "").strip()
    decoder = json.JSONDecoder()
    fallback = None
    for start in range(len(text) - 1, -1, -1):
        if text[start] != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and "verdict" in obj:
            return json.dumps(obj)
        if fallback is None:
            fallback = text[start:]
    return fallback


def parse_answer(text: str) -> Parsed:
    """Validate an answer against the closed label set and the JSON schema in the prompt."""
    blob = _extract_json(text or "")
    if blob is None:
        return Parsed(False, problem="no JSON object with a 'verdict' found")
    try:
        obj = json.loads(blob)
    except json.JSONDecodeError as exc:
        return Parsed(False, problem=f"invalid JSON: {exc.msg}")
    if not isinstance(obj, dict):
        return Parsed(False, problem="JSON is not an object")
    verdict = obj.get("verdict")
    findings = obj.get("findings", [])
    if isinstance(verdict, str):
        verdict = [verdict]
    if not isinstance(verdict, list) or not verdict or not all(isinstance(v, str) for v in verdict):
        return Parsed(False, problem="'verdict' must be a non-empty list of labels")
    verdict = [v.strip().lower() for v in verdict]
    unknown = [v for v in verdict if v not in ALL_LABELS]
    if unknown:
        return Parsed(False, problem=f"unknown labels {unknown}")
    if "none" in verdict and len(set(verdict)) > 1:
        return Parsed(False, problem="'none' combined with another label")
    if not isinstance(findings, list):
        return Parsed(False, problem="'findings' must be a list")
    clean = []
    for f in findings:
        if not isinstance(f, dict) or f.get("label") not in VULN_LABELS:
            return Parsed(False, problem="each finding needs a label 'reentrancy' or 'integer_overflow'")
        clean.append({"label": f["label"], "function": str(f.get("function", "")),
                      "evidence": str(f.get("evidence", ""))})
    verdict = sorted(set(verdict))
    finding_labels = sorted({f["label"] for f in clean})
    expected = [] if verdict == ["none"] else verdict
    return Parsed(True, verdict=verdict, findings=clean,
                  findings_mismatch=finding_labels != expected)


# ---------------------------------------------------------------- providers
@dataclass
class Reply:
    text: str
    model_reported: Optional[str]
    stop_reason: Optional[str]
    input_tokens: int
    output_tokens: int


class Provider:
    name = "base"

    def __init__(self, cfg: LLMConfig):
        self.cfg = cfg

    def sampling_sent(self) -> dict:
        """Exactly the sampling settings included in each request."""
        sent = {"max_tokens": self.cfg.max_tokens}
        if self.cfg.temperature is not None:
            sent["temperature"] = self.cfg.temperature
        return sent

    def complete(self, messages: list[dict]) -> Reply:  # pragma: no cover - interface
        raise NotImplementedError


class AnthropicProvider(Provider):
    name = "anthropic"

    def __init__(self, cfg: LLMConfig):
        super().__init__(cfg)
        import anthropic  # imported here so tests and the mock need no SDK
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set (put it in .env)")
        self.client = anthropic.Anthropic(api_key=key, timeout=cfg.request_timeout_s, max_retries=3)

    def complete(self, messages: list[dict]) -> Reply:
        kwargs = {"model": self.cfg.model, "messages": messages, **self.sampling_sent()}
        resp = self.client.messages.create(**kwargs)
        text = "".join(getattr(b, "text", "") for b in resp.content if getattr(b, "type", "") == "text")
        return Reply(text, getattr(resp, "model", None), getattr(resp, "stop_reason", None),
                     resp.usage.input_tokens, resp.usage.output_tokens)


class OpenAIProvider(Provider):
    name = "openai"

    def __init__(self, cfg: LLMConfig):
        super().__init__(cfg)
        import openai
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            raise RuntimeError("OPENAI_API_KEY is not set (put it in .env)")
        self.client = openai.OpenAI(api_key=key, timeout=cfg.request_timeout_s, max_retries=3)

    def sampling_sent(self) -> dict:
        sent = {"max_completion_tokens": self.cfg.max_tokens}
        if self.cfg.temperature is not None:
            sent["temperature"] = self.cfg.temperature
        return sent

    def complete(self, messages: list[dict]) -> Reply:
        resp = self.client.chat.completions.create(model=self.cfg.model, messages=messages,
                                                   **self.sampling_sent())
        choice = resp.choices[0]
        return Reply(choice.message.content or "", resp.model, choice.finish_reason,
                     resp.usage.prompt_tokens, resp.usage.completion_tokens)


class MockProvider(Provider):
    """Deterministic offline stand-in that applies the shallow rule from the proposal
    ("arithmetic not wrapped in SafeMath is an overflow"). For testing the pipeline only."""
    name = "mock"

    _ARITH = re.compile(r"(\+=|-=|\*=|[\w\]\)]\s*[+\-*]\s*[\w(])")

    def complete(self, messages: list[dict]) -> Reply:
        user = messages[0]["content"]
        code = user.split("```solidity", 1)[-1]
        code = re.sub(r"library SafeMath \{.*?\n\}", "", code, flags=re.DOTALL)
        labels = []
        if ".call{value:" in code or ".call.value(" in code:
            labels.append("reentrancy")
        if self._ARITH.search(code):
            labels.append("integer_overflow")
        findings = [{"label": l, "function": "", "evidence": "mock"} for l in labels]
        text = json.dumps({"verdict": labels or ["none"], "findings": findings})
        return Reply(text, "mock", "end_turn", len(user) // 4, len(text) // 4)


PROVIDERS = {"anthropic": AnthropicProvider, "openai": OpenAIProvider, "mock": MockProvider}


def make_provider(cfg: LLMConfig) -> Provider:
    return PROVIDERS[cfg.provider](cfg)


def load_env(root: Path) -> None:
    """Load API keys from <repo>/.env if python-dotenv is installed (it is pinned)."""
    try:
        from dotenv import load_dotenv
    except ImportError:  # pragma: no cover
        return
    load_dotenv(Path(root) / ".env", override=False)


# ---------------------------------------------------------------- one audit
def audit(provider: Provider, prompt_text: str, source: str, max_retries: int) -> dict:
    """One file, one prompt: ask, validate, retry on an invalid answer, return the record fields."""
    messages = [{"role": "user", "content": build_user_message(prompt_text, source)}]
    raws, problems = [], []
    in_tok = out_tok = 0
    reply = None
    parsed = Parsed(False)
    for attempt in range(max_retries + 1):
        reply = provider.complete(messages)
        raws.append(reply.text)
        in_tok += reply.input_tokens
        out_tok += reply.output_tokens
        parsed = parse_answer(reply.text)
        if parsed.valid:
            break
        problems.append(parsed.problem)
        messages = messages + [{"role": "assistant", "content": reply.text or "(empty)"},
                               {"role": "user", "content": RETRY_MESSAGE}]
    return {
        "valid": parsed.valid,
        "verdict": parsed.verdict if parsed.valid else [],
        "findings": parsed.findings if parsed.valid else [],
        "findings_mismatch": parsed.findings_mismatch,
        "invalid_reasons": problems,
        "attempts": len(raws),
        "raw": raws,
        "model_reported": reply.model_reported if reply else None,
        "stop_reason": reply.stop_reason if reply else None,
        "input_tokens": in_tok,
        "output_tokens": out_tok,
    }
