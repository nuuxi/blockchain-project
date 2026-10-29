"""Remove benchmark hints from Solidity source (owner: Member A).

P05 and P34 (p. 34) show that names and in-code labels inflate detection results, so every
overflow variant is built with: comments removed (this also removes `@vulnerable_at_lines` and
`<yes> <report>` annotations), user identifiers renamed to neutral names, and a uniform layout.
"""
from __future__ import annotations

import re
import textwrap
from typing import Iterable

from protaudit.manifest import normalise_newlines

# Words that must not appear anywhere in a built overflow file (case-insensitive).
BANNED_RE = re.compile(
    r"overflow|underflow|vulnerab|insecure|<yes>|<report>|@source|@author|benign|exploit|"
    r"attack|feasible|challenge|wrap",
    re.IGNORECASE,
)
STRING_RE = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def strip_comments(src: str) -> str:
    """Remove // and /* */ comments (not inside string literals).

    A line that held only a comment is removed completely, so no blank line reveals where a
    comment was. Lines that were blank in the original are kept.
    """
    src = normalise_newlines(src)
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j == -1 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            if j == -1:
                raise ValueError("unterminated block comment")
            out.append("\n" * src.count("\n", i, j))
            i = j + 2
        else:
            out.append(c)
            i += 1
    original = src.split("\n")
    stripped = "".join(out).split("\n")
    if len(original) != len(stripped):  # pragma: no cover - guarded by construction
        raise AssertionError("line count changed while stripping comments")
    kept = [new for old, new in zip(original, stripped)
            if not (new.strip() == "" and old.strip() != "")]
    return "\n".join(kept)


def rename_identifiers(src: str, mapping: dict[str, str]) -> str:
    """Rename whole identifiers outside string literals.

    Identifiers right after a dot (members such as msg.value, x.add(...)) are never renamed.
    All names are replaced in one pass, so a new name is never renamed again.
    """
    if not mapping:
        return src
    names = sorted(mapping, key=len, reverse=True)
    pattern = re.compile(r"(?<![\w$.])(" + "|".join(map(re.escape, names)) + r")(?![\w$])")
    parts = STRING_RE.split(src)
    strings = STRING_RE.findall(src)
    renamed = [pattern.sub(lambda m: mapping[m.group(1)], part) for part in parts]
    out = renamed[0]
    for s, part in zip(strings, renamed[1:]):
        out += s + part
    return out


def normalise_layout(src: str) -> str:
    """Uniform layout: tabs to 4 spaces, no trailing spaces, common indentation removed,
    at most one blank line in a row, and no blank line right after `{` or right before `}`."""
    lines = [line.expandtabs(4).rstrip() for line in normalise_newlines(src).split("\n")]
    text = textwrap.dedent("\n".join(lines))
    out: list[str] = []
    for line in text.split("\n"):
        if line.strip() == "":
            if out and out[-1] != "" and not out[-1].endswith("{"):
                out.append("")
            continue
        if out and out[-1] == "" and line.strip().startswith("}"):
            out.pop()
        out.append(line)
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out) + "\n"


def identifiers(src: str) -> list[tuple[str, bool]]:
    """(identifier, follows_a_dot) for every identifier outside strings and comments."""
    code = STRING_RE.sub('""', strip_comments(src))
    found = []
    for m in IDENT_RE.finditer(code):
        start = m.start()
        if start > 0 and (code[start - 1].isdigit() or code[start - 1] in "_$"):
            continue
        prev = code[:start].rstrip()
        found.append((m.group(0), prev.endswith(".")))
    return found


def banned_words(src: str) -> list[str]:
    return sorted({m.group(0).lower() for m in BANNED_RE.finditer(src)})


def leftover_names(src: str, original_names: Iterable[str]) -> list[str]:
    """Original identifiers that still appear (outside member access) after renaming."""
    present = {name for name, after_dot in identifiers(src) if not after_dot}
    return sorted(set(original_names) & present)


def unexpected_identifiers(src: str, allowed_pattern: re.Pattern, keywords: set[str],
                           members: set[str]) -> list[str]:
    """Identifiers that are neither neutral names, language keywords/builtins, nor allowed members."""
    bad = set()
    for name, after_dot in identifiers(src):
        if after_dot:
            if name not in members:
                bad.add("." + name)
        elif not (allowed_pattern.fullmatch(name) or name in keywords):
            bad.add(name)
    return sorted(bad)
