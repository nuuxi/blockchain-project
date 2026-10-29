"""Manifest of every built input file (owner: Member C).

data/manifest.csv is the single list of inputs that every runner (LLM, Slither, Mythril) and the
scorer read. One row per built file. Hashes are computed on text with LF line endings, so the same
file gives the same hash on Windows, macOS and Linux.
"""
from __future__ import annotations

import csv
import hashlib
import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

COLUMNS = [
    "file_id", "arm", "base_id", "source_file", "state", "label", "era", "protection",
    "solc_version", "path", "sha256", "labelled_functions", "n_lines",
]

OVERFLOW_STATES = ("S1", "S2", "S3", "S4", "S5")
REENTRANCY_STATES = ("vulnerable", "fixed")


class ManifestRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_id: str = Field(pattern=r"^(ov|re)-[a-z0-9]+-[A-Za-z0-9]+$")
    arm: Literal["overflow", "reentrancy"]
    base_id: str
    source_file: str
    state: str
    label: Literal["reentrancy", "integer_overflow", "none"]
    era: Literal["pre08", "post08"]
    protection: str
    solc_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    path: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    labelled_functions: str = ""
    n_lines: int = Field(gt=0)

    @model_validator(mode="after")
    def _consistent(self) -> "ManifestRow":
        if self.arm == "overflow":
            if self.state not in OVERFLOW_STATES:
                raise ValueError(f"{self.file_id}: overflow state must be one of {OVERFLOW_STATES}")
            if self.label == "reentrancy":
                raise ValueError(f"{self.file_id}: overflow files cannot carry the reentrancy label")
        else:
            if self.state not in REENTRANCY_STATES:
                raise ValueError(f"{self.file_id}: reentrancy state must be one of {REENTRANCY_STATES}")
            expected = "reentrancy" if self.state == "vulnerable" else "none"
            if self.label != expected:
                raise ValueError(f"{self.file_id}: {self.state} file must be labelled '{expected}'")
        if "\\" in self.path:
            raise ValueError(f"{self.file_id}: path must use '/' separators")
        return self


def normalise_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def sha256_text(text: str) -> str:
    return hashlib.sha256(normalise_newlines(text).encode("utf-8")).hexdigest()


def read_text_lf(path: Path) -> str:
    return normalise_newlines(Path(path).read_bytes().decode("utf-8"))


def sha256_file(path: Path) -> str:
    return sha256_text(read_text_lf(path))


def write_text_lf(path: Path, text: str) -> None:
    """Write text with LF line endings on every platform."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(normalise_newlines(text))


def write_manifest(rows: list[ManifestRow], path: Path) -> None:
    ids = [r.file_id for r in rows]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"duplicate file_id in manifest: {dupes}")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        for row in sorted(rows, key=lambda r: r.file_id):
            writer.writerow(row.model_dump())


def read_manifest(path: Path) -> list[ManifestRow]:
    with Path(path).open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames != COLUMNS:
            raise ValueError(f"manifest columns {reader.fieldnames} != expected {COLUMNS}")
        return [ManifestRow(**row) for row in reader]


def check_files(rows: list[ManifestRow], root: Path) -> list[str]:
    """Problems found when comparing built files on disk with the manifest (empty list = all good)."""
    problems = []
    for row in rows:
        p = Path(root) / row.path
        if not p.is_file():
            problems.append(f"{row.file_id}: missing file {row.path}")
        elif sha256_file(p) != row.sha256:
            problems.append(f"{row.file_id}: SHA-256 differs from manifest ({row.path})")
    return problems


def overflow_rows(rows: list[ManifestRow], states: list[str] | None = None) -> list[ManifestRow]:
    """Overflow rows, optionally limited to some states (e.g. the S1/S4/S5 fallback)."""
    keep = set(states) if states else set(OVERFLOW_STATES)
    return [r for r in rows if r.arm == "overflow" and r.state in keep]


_BASE_RE = re.compile(r"^ov-(?P<base>[a-z0-9]+)-S[1-5]$")


def base_of(file_id: str) -> str | None:
    m = _BASE_RE.match(file_id)
    return m.group("base") if m else None
