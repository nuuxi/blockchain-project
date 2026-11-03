"""Append-only JSONL result logs shared by all runners (owner: Member C).

Every detector call is one JSON line. Runs can be stopped and restarted: a runner skips every
key that is already in its log, so no call is paid for twice and no result is overwritten.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Iterator


def read_records(path: Path) -> list[dict]:
    path = Path(path)
    if not path.is_file():
        return []
    records = []
    with path.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno} is not valid JSON ({exc})") from exc
    return records


def append_record(path: Path, record: dict) -> None:
    """Append one record and flush it to disk immediately (safe to stop the run at any time)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
        fh.flush()


def done_keys(records: Iterable[dict], fields: tuple[str, ...]) -> set[tuple]:
    return {tuple(r.get(f) for f in fields) for r in records}


def pending(items: Iterable[dict], done: set[tuple], fields: tuple[str, ...]) -> Iterator[dict]:
    for item in items:
        if tuple(item[f] for f in fields) not in done:
            yield item


def slug(text: str) -> str:
    """File-name-safe version of a provider or model name."""
    return "".join(c if c.isalnum() or c in "-._" else "_" for c in text)
