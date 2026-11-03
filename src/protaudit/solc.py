"""Choose the solc version for a Solidity file from its pragma (owner: Member B).

Rule (config/tools.yaml, version_policy: highest_matching): the highest released solc version that
satisfies the file's pragma. Post-0.8 variants use tools.solc.post08_version when it satisfies
the pragma. The list of releases is fixed here, so the choice is the same on every machine and
does not need the network.
"""
from __future__ import annotations

import re
from typing import Optional

Version = tuple[int, int, int]


def _series(major: int, minor: int, first: int, last: int) -> list[Version]:
    return [(major, minor, p) for p in range(first, last + 1)]


# Released solc versions that py-solc-x can install (it supports >= 0.4.11).
KNOWN_RELEASES: list[Version] = (
    _series(0, 4, 11, 26) + _series(0, 5, 0, 17) + _series(0, 6, 0, 12)
    + _series(0, 7, 0, 6) + _series(0, 8, 0, 29)
)

PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_TOKEN_RE = re.compile(r"^(\^|~|>=|<=|>|<|=)?\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?$")


def parse_version(text: str) -> Version:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", text.strip())
    if not m:
        raise ValueError(f"not a full version: {text!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def format_version(v: Version) -> str:
    return f"{v[0]}.{v[1]}.{v[2]}"


def pragma_of(source: str) -> str:
    """The version expression of the first `pragma solidity ...;` in the source."""
    m = PRAGMA_RE.search(source)
    if not m:
        raise ValueError("no 'pragma solidity' found")
    return m.group(1).strip()


def _constraints(expr: str) -> list[tuple[str, Version]]:
    if "||" in expr:
        raise ValueError(f"'||' in pragma is not supported: {expr!r}")
    # join operators separated from their version by spaces, e.g. ">= 0.4.22"
    tokens = re.sub(r"(\^|~|>=|<=|>|<|=)\s+", r"\1", expr.strip()).split()
    out: list[tuple[str, Version]] = []
    for tok in tokens:
        m = _TOKEN_RE.match(tok)
        if not m:
            raise ValueError(f"cannot parse pragma token {tok!r}")
        op = m.group(1) or "="
        major, minor, patch = int(m.group(2)), m.group(3), m.group(4)
        v = (major, int(minor or 0), int(patch or 0))
        if op == "^":
            if v[0] > 0:
                upper = (v[0] + 1, 0, 0)
            elif v[1] > 0:
                upper = (0, v[1] + 1, 0)
            else:
                upper = (0, 0, v[2] + 1)
            out += [(">=", v), ("<", upper)]
        elif op == "~":
            out += [(">=", v), ("<", (v[0], v[1] + 1, 0))]
        elif op == "=" and (minor is None or patch is None):
            # partial exact version such as "0.4" means any 0.4.x
            upper = (v[0], v[1] + 1, 0) if minor is not None else (v[0] + 1, 0, 0)
            out += [(">=", v), ("<", upper)]
        else:
            out.append((op, v))
    return out


def satisfies(version: Version, expr: str) -> bool:
    ops = {
        "=": lambda a, b: a == b, ">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b,
        ">": lambda a, b: a > b, "<": lambda a, b: a < b,
    }
    return all(ops[op](version, bound) for op, bound in _constraints(expr))


def select_version(expr: str, preferred: Optional[str] = None,
                   releases: Optional[list[Version]] = None) -> str:
    """Preferred version if it satisfies the pragma, else the highest matching known release."""
    if preferred and satisfies(parse_version(preferred), expr):
        return preferred
    candidates = [v for v in (releases or KNOWN_RELEASES) if satisfies(v, expr)]
    if not candidates:
        raise ValueError(f"no known solc release satisfies pragma {expr!r}")
    return format_version(max(candidates))


def version_for_source(source: str, post08_version: Optional[str] = None) -> str:
    """solc version for a source file. post08_version is used when the pragma allows it."""
    return select_version(pragma_of(source), preferred=post08_version)


def solc_executable(version: str) -> str:
    """Path of the solc binary for a version, installing it with py-solc-x if needed (network)."""
    import solcx  # imported here so the rest of this module works without py-solc-x
    from solcx.install import get_executable

    installed = {str(v) for v in solcx.get_installed_solc_versions()}
    if version not in installed:
        print(f"installing solc {version} ...")
        solcx.install_solc(version)
    return str(get_executable(version))
