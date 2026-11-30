"""Build the five protection states S1-S5 from one base contract (owner: Member A).

A base specification (data/bases/<id>.yaml) is our own file: it names the SmartBugs source,
its SHA-256, the labelled arithmetic lines, every arithmetic statement with its SafeMath form,
the syntax edits needed for Solidity 0.8, and the identifier renaming. No third-party code is
stored in it beyond the single statements it rewrites.

Per state (config/states.yaml), applied to every arithmetic statement listed in `ops`:
  S1 pre-0.8, original statements.
  S2 pre-0.8, SafeMath library + `using`, every statement routed through SafeMath.
  S3 pre-0.8, SafeMath library + `using`, unlabelled statements routed through SafeMath,
     labelled statements left unprotected.
  S4 Solidity 0.8 (pragma ^0.8.0, syntax ported), default checked arithmetic.
  S5 as S4, with each labelled statement inside `unchecked { }`.
Then comments are removed, identifiers renamed, and the layout normalised (neutralise.py).
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from protaudit.config import StatesConfig
from protaudit.manifest import normalise_newlines, sha256_text
from protaudit.neutralise import (normalise_layout, rename_identifiers, strip_comments)
from protaudit.solc import PRAGMA_RE

POST08_PRAGMA = "^0.8.0"
USING_LINE = "using SafeMath for uint256;"
# SAFEMATH_LIBRARY is not our code: it is adapted from SafeMath in OpenZeppelin Contracts v2.0.0
# (contracts/math/SafeMath.sol). add and mul are unchanged; sub returns a - b directly instead of
# through a local variable (same behaviour); div and mod are left out; comments are removed so that
# built files carry no comments (neutralisation). MIT licence; the copyright notice and licence text
# are in THIRD_PARTY_NOTICES.md. Editing this string changes every S2/S3 file and the manifest hashes.
SAFEMATH_LIBRARY = """library SafeMath {
    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        uint256 c = a + b;
        require(c >= a);
        return c;
    }

    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        require(b <= a);
        return a - b;
    }

    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        if (a == 0) {
            return 0;
        }
        uint256 c = a * b;
        require(c / a == b);
        return c;
    }
}"""

# Neutral names allowed in built files: contract C; functions f1..; state variables v1..;
# parameters p1..; local variables x1..; constants K1..
NEUTRAL_NAME_RE = re.compile(r"C|f\d+|v\d+|p\d+|x\d+|K\d+")
SOLIDITY_KEYWORDS = {
    "pragma", "solidity", "contract", "library", "function", "constructor", "returns", "return",
    "public", "private", "internal", "external", "pure", "view", "constant", "payable", "mapping",
    "address", "uint", "uint256", "uint8", "int", "int256", "bool", "true", "false", "if", "else",
    "require", "assert", "revert", "msg", "block", "now", "this", "ether", "wei", "weeks", "days",
    "hours", "minutes", "seconds", "unchecked", "using", "for", "memory", "storage",
    # SafeMath library inserted in S2/S3
    "SafeMath", "add", "sub", "mul", "a", "b", "c",
}
ALLOWED_MEMBERS = {"sender", "value", "timestamp", "transfer", "balance", "add", "sub", "mul"}

_MARK_LIB = "__PROTAUDIT_SAFEMATH_LIBRARY__"
_MARK_USING = "__PROTAUDIT_USING_SAFEMATH__"
_ARITH_RE = re.compile(r"(?<![+\-*/])(\+=|-=|\*=|\+(?!\+)|-(?![-=>])|\*(?!\*))")
_HEADER_LINES_RE = re.compile(r"@vulnerable_at_lines:\s*([\d,\s]+)")


class Op(BaseModel):
    model_config = ConfigDict(extra="forbid")
    line: int = Field(gt=0)
    labelled: bool
    safemath: str

    @field_validator("safemath")
    @classmethod
    def _uses_safemath(cls, v: str) -> str:
        if not re.search(r"\.(add|sub|mul)\(", v):
            raise ValueError(f"SafeMath form must call .add/.sub/.mul: {v!r}")
        return v.strip()


class BaseSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base_id: str = Field(pattern=r"^b\d{2}$")
    source: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    labelled_lines: list[int]
    contract_line: int = Field(gt=0)
    rename: dict[str, str]
    ops: list[Op]
    post08: dict[int, str] = Field(default_factory=dict)
    note: str = ""

    @model_validator(mode="after")
    def _consistent(self) -> "BaseSpec":
        lines = [op.line for op in self.ops]
        if len(lines) != len(set(lines)):
            raise ValueError(f"{self.base_id}: an op line is listed twice")
        labelled = sorted(op.line for op in self.ops if op.labelled)
        if labelled != sorted(self.labelled_lines):
            raise ValueError(f"{self.base_id}: labelled ops {labelled} != labelled_lines {self.labelled_lines}")
        bad = [v for v in self.rename.values() if not NEUTRAL_NAME_RE.fullmatch(v)]
        if bad:
            raise ValueError(f"{self.base_id}: rename targets must be neutral names, got {bad}")
        values = list(self.rename.values())
        if len(values) != len(set(values)):
            raise ValueError(f"{self.base_id}: two identifiers renamed to the same name")
        return self


def load_spec(path: Path) -> BaseSpec:
    with Path(path).open(encoding="utf-8") as fh:
        return BaseSpec(**yaml.safe_load(fh))


def arithmetic_lines(src: str) -> list[int]:
    """1-based line numbers of code lines (comments ignored) that contain + - * operators."""
    found = []
    for no, code in enumerate(_comment_mask(normalise_newlines(src)), start=1):
        code = re.sub(r'"[^"]*"', '""', code)
        if PRAGMA_RE.search(code):
            continue
        if _ARITH_RE.search(code):
            found.append(no)
    return found


def _comment_mask(text: str) -> list[str]:
    """Lines of text with comment characters replaced by spaces (line numbering is kept)."""
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out).split("\n")


def header_labelled_lines(raw: str) -> list[int]:
    m = _HEADER_LINES_RE.search(raw)
    if not m:
        return []
    return sorted(int(x) for x in re.split(r"[,\s]+", m.group(1).strip()) if x)


def check_source(spec: BaseSpec, raw: str) -> list[str]:
    """Problems with a spec against its raw source (empty list = consistent)."""
    problems = []
    raw = normalise_newlines(raw)
    lines = raw.split("\n")
    if sha256_text(raw) != spec.sha256:
        problems.append(f"{spec.base_id}: {spec.source} SHA-256 differs from the spec (wrong commit?)")
    header = header_labelled_lines(raw)
    if header != sorted(spec.labelled_lines):
        problems.append(f"{spec.base_id}: @vulnerable_at_lines {header} != labelled_lines {spec.labelled_lines}")
    arith = set(arithmetic_lines(raw))
    op_lines = {op.line for op in spec.ops}
    if arith - op_lines:
        problems.append(f"{spec.base_id}: arithmetic on lines {sorted(arith - op_lines)} is not listed in ops")
    if op_lines - arith:
        problems.append(f"{spec.base_id}: ops lines {sorted(op_lines - arith)} contain no arithmetic")
    if spec.contract_line > len(lines) or not re.search(r"\bcontract\s+\w+", lines[spec.contract_line - 1]):
        problems.append(f"{spec.base_id}: contract_line {spec.contract_line} is not a contract declaration")
    for no in spec.post08:
        if no > len(lines):
            problems.append(f"{spec.base_id}: post08 line {no} is beyond the end of the file")
    return problems


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _member_indent(lines: list[str], contract_line: int) -> str:
    mask = _comment_mask("\n".join(lines))
    for idx in range(contract_line, len(lines)):
        if mask[idx].strip():
            return _indent(lines[idx].expandtabs(4))
    return "    "


def build_state(spec: BaseSpec, raw: str, era: str, protection: str) -> str:
    """Source text of one protection state."""
    lines = normalise_newlines(raw).split("\n")
    ops = {op.line: op for op in spec.ops}
    with_safemath = protection in ("safemath_applied", "safemath_present_not_applied")
    member_indent = _member_indent(lines, spec.contract_line)
    out: list[str] = []
    for no, line in enumerate(lines, start=1):
        ind = _indent(line)
        text = line
        if era == "post08":
            if no in spec.post08:
                text = ind + spec.post08[no].strip()
            if PRAGMA_RE.search(text):
                text = PRAGMA_RE.sub(f"pragma solidity {POST08_PRAGMA};", text)
            if protection == "unchecked" and no in ops and ops[no].labelled:
                stmt = strip_comments(text).strip()
                text = ind + "unchecked { " + stmt + " }"
        elif no in ops:
            op = ops[no]
            if protection == "safemath_applied" or (
                    protection == "safemath_present_not_applied" and not op.labelled):
                text = ind + op.safemath
        out.append(text)
        if with_safemath and PRAGMA_RE.search(line):
            out.append(ind + _MARK_LIB)
        if with_safemath and no == spec.contract_line:
            out.append(member_indent + _MARK_USING)
    src = strip_comments("\n".join(out))
    src = rename_identifiers(src, spec.rename)
    src = normalise_layout(src)
    final = []
    for line in src.split("\n"):
        if line.strip() == _MARK_LIB:
            final.append("")
            final.extend(_indent(line) + l if l else "" for l in SAFEMATH_LIBRARY.split("\n"))
            final.append("")
        elif line.strip() == _MARK_USING:
            final.append(_indent(line) + USING_LINE)
        else:
            final.append(line)
    return normalise_layout("\n".join(final))


def build_base(spec: BaseSpec, raw: str, states_cfg: StatesConfig) -> dict[str, str]:
    """All protection states of one base, keyed by state name (S1..S5)."""
    return {name: build_state(spec, raw, sd.era, sd.protection)
            for name, sd in states_cfg.states.items()}


def labelled_functions(spec: BaseSpec, raw: str) -> list[str]:
    """Neutral names of the functions that contain a labelled line."""
    lines = normalise_newlines(raw).split("\n")
    names = set()
    for no in spec.labelled_lines:
        for idx in range(no - 1, -1, -1):
            m = re.search(r"\bfunction\s+(\w+)|\b(constructor)\b", lines[idx])
            if m:
                original = m.group(1) or m.group(2)
                names.add(spec.rename.get(original, original))
                break
    return sorted(names)


def without_library(src: str) -> str:
    return src.replace(SAFEMATH_LIBRARY, "")
