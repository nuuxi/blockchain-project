"""Fetch the third-party sources at pinned commits (owner: Member A).

Sources are cloned into data/raw/ (git-ignored). data/SOURCES.lock.json records the exact commit
of each source and is committed, so every member and every clean clone builds from the same files.
Line endings are never converted (core.autocrlf=false), so hashes match on Windows, and long
paths are allowed (core.longpaths=true; some P05 paths are close to the Windows 260-character limit).
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Optional

from protaudit.config import Config, SourceRepo
from protaudit.meta import utc_now

SOURCE_NAMES = ("smartbugs_curated", "p05_suite")


def run_git(args: list[str], cwd: Optional[Path] = None) -> str:
    try:
        res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)
    except FileNotFoundError as exc:
        raise RuntimeError("git is not installed or not on PATH") from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"git {' '.join(args)} failed:\n{exc.stderr.strip()}") from exc
    return res.stdout.strip()


def read_lock(path: Path) -> dict:
    path = Path(path)
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def write_lock(path: Path, lock: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(lock, indent=2, sort_keys=True) + "\n")


def source_dir(cfg: Config, name: str) -> Path:
    return cfg.path("raw") / name


def fetch_source(name: str, src: SourceRepo, dest: Path, locked_commit: Optional[str]) -> str:
    """Clone (or update) one source and check out the locked commit, else src.ref, else HEAD."""
    dest = Path(dest)
    if not (dest / ".git").is_dir():
        dest.parent.mkdir(parents=True, exist_ok=True)
        print(f"[{name}] cloning {src.url}")
        run_git(["clone", "--quiet", "--no-checkout", "--config", "core.autocrlf=false",
                 "--config", "core.longpaths=true", src.url, str(dest)])
    else:
        print(f"[{name}] fetching updates")
        run_git(["config", "core.autocrlf", "false"], cwd=dest)
        run_git(["config", "core.longpaths", "true"], cwd=dest)
        run_git(["fetch", "--quiet", "origin"], cwd=dest)
    target = locked_commit or src.ref or "origin/HEAD"
    run_git(["checkout", "--quiet", "--force", "--detach", target], cwd=dest)
    commit = run_git(["rev-parse", "HEAD"], cwd=dest)
    if locked_commit and commit != locked_commit:
        raise RuntimeError(f"[{name}] checked out {commit}, but the lock file says {locked_commit}")
    if src.ref and not commit.startswith(src.ref):
        raise RuntimeError(f"[{name}] checked out {commit}, but config/sources.yaml pins {src.ref}")
    return commit


def expected_files(cfg: Config) -> dict[str, list[Path]]:
    """Files the pipeline needs from each source (used to check a fetch is complete)."""
    sb = cfg.sources.smartbugs_curated
    p05 = cfg.sources.p05_suite
    sb_dir = source_dir(cfg, "smartbugs_curated") / sb.subdir
    p05_dir = source_dir(cfg, "p05_suite") / p05.subdir
    p05_files = []
    for name in p05.pairs or []:
        p05_files.append(p05_dir / p05.vulnerable_pattern.format(name=name))
        p05_files.append(p05_dir / p05.fixed_pattern.format(name=name))
    return {"smartbugs_curated": [sb_dir], "p05_suite": p05_files}


def smartbugs_file(cfg: Config, file_name: str) -> Path:
    return source_dir(cfg, "smartbugs_curated") / cfg.sources.smartbugs_curated.subdir / file_name


def p05_pair(cfg: Config, name: str) -> tuple[Path, Path]:
    p05 = cfg.sources.p05_suite
    d = source_dir(cfg, "p05_suite") / p05.subdir
    return d / p05.vulnerable_pattern.format(name=name), d / p05.fixed_pattern.format(name=name)


def fetch_all(cfg: Config) -> dict:
    """Fetch every source, write the lock file if it is new or incomplete, return the lock."""
    lock_path = cfg.path("sources_lock")
    lock = read_lock(lock_path)
    changed = False
    for name in SOURCE_NAMES:
        src: SourceRepo = getattr(cfg.sources, name)
        locked = lock.get(name, {}).get("commit")
        commit = fetch_source(name, src, source_dir(cfg, name), locked)
        if name not in lock:
            lock[name] = {"url": src.url, "commit": commit, "pinned_utc": utc_now()}
            changed = True
        print(f"[{name}] at {commit}")
    missing = [str(p) for files in expected_files(cfg).values() for p in files if not p.exists()]
    if missing:
        raise RuntimeError("fetched sources are missing expected files:\n  " + "\n  ".join(missing))
    if changed:
        write_lock(lock_path, lock)
        print(f"wrote {lock_path.relative_to(cfg.root).as_posix()} (commit it)")
    return lock
