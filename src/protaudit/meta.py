"""Run metadata recorded with every result file (owner: Member B).

Guideline, Stage 4: record library versions, compiler version and the date data was produced.
"""
from __future__ import annotations

import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Optional

TRACKED_PACKAGES = (
    "PyYAML", "pydantic", "numpy", "pandas", "scipy", "matplotlib",
    "py-solc-x", "slither-analyzer", "crytic-compile", "anthropic", "openai",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def package_versions(names: tuple[str, ...] = TRACKED_PACKAGES) -> dict[str, Optional[str]]:
    out: dict[str, Optional[str]] = {}
    for name in names:
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    return out


def git_commit(root: Path) -> Optional[str]:
    """Current commit of this repository, with '-dirty' if there are uncommitted changes."""
    try:
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True,
                             text=True, check=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True,
                               text=True, check=True).stdout.strip()
        return sha + ("-dirty" if dirty else "")
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def collect(root: Path, extra: Optional[dict] = None) -> dict:
    """Metadata block stored in every results file."""
    data = {
        "timestamp_utc": utc_now(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "repo_commit": git_commit(root),
        "packages": package_versions(),
    }
    if extra:
        data.update(extra)
    return data


def write_json(path: Path, obj: dict) -> None:
    """Write JSON with LF line endings on every platform (Windows would otherwise write CRLF)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(obj, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    # src/protaudit/meta.py -> repository root is two levels above the package directory
    print(json.dumps(collect(Path(__file__).resolve().parents[2]), indent=2))
