"""Build every input file and the manifest (owner: Member A).

Usage:
  python scripts/build_dataset.py           build data/build/ and write data/manifest.csv
  python scripts/build_dataset.py --check   build, then compare with the committed manifest
                                            (use this in a clean clone; changes nothing in git)

Overflow arm: each data/bases/bNN.yaml + its SmartBugs file -> 5 states S1-S5 (5 files per base),
neutralised, with a unified diff from S1 for review in data/build/diffs/.
Reentrancy arm: the 8 P05 pairs, copied unchanged except for LF line endings (16 files).
Run scripts/fetch_data.py first.
"""
from __future__ import annotations

import argparse
import difflib
import shutil
import sys
from pathlib import Path

from protaudit.config import Config, load_config
from protaudit.manifest import (ManifestRow, read_manifest, read_text_lf, sha256_text,
                                write_manifest, write_text_lf)
from protaudit.neutralise import banned_words, leftover_names, unexpected_identifiers
from protaudit.solc import version_for_source
from protaudit.sources import p05_pair, smartbugs_file
from protaudit.variants import (ALLOWED_MEMBERS, NEUTRAL_NAME_RE, SOLIDITY_KEYWORDS, build_base,
                                check_source, labelled_functions, load_spec,
                                without_library)


def neutrality_problems(file_id: str, text: str, original_names: list[str]) -> list[str]:
    problems = []
    if words := banned_words(text):
        problems.append(f"{file_id}: banned words {words}")
    if names := leftover_names(without_library(text), original_names):
        problems.append(f"{file_id}: original identifiers left {names}")
    if odd := unexpected_identifiers(text, NEUTRAL_NAME_RE, SOLIDITY_KEYWORDS, ALLOWED_MEMBERS):
        problems.append(f"{file_id}: identifiers not renamed {odd}")
    return problems


def build_overflow(cfg: Config, out_dir: Path, diff_dir: Path) -> tuple[list[ManifestRow], list[str]]:
    rows, problems = [], []
    spec_paths = sorted(cfg.path("bases").glob("b*.yaml"))
    if not spec_paths:
        return rows, ["no base specifications in data/bases/"]
    seen_sources = set()
    post08 = cfg.tools.solc.post08_version
    for spec_path in spec_paths:
        spec = load_spec(spec_path)
        if spec_path.stem != spec.base_id:
            problems.append(f"{spec_path.name}: base_id {spec.base_id} does not match the file name")
        if spec.source in seen_sources:
            problems.append(f"{spec.base_id}: source {spec.source} is used by another base")
        seen_sources.add(spec.source)
        raw_path = smartbugs_file(cfg, spec.source)
        if not raw_path.is_file():
            problems.append(f"{spec.base_id}: {raw_path} not found (run scripts/fetch_data.py)")
            continue
        raw = read_text_lf(raw_path)
        source_problems = check_source(spec, raw)
        if source_problems:
            problems += source_problems
            continue
        texts = build_base(spec, raw, cfg.states)
        funcs = ";".join(labelled_functions(spec, raw))
        for state, text in texts.items():
            sd = cfg.states.states[state]
            file_id = f"ov-{spec.base_id}-{state}"
            problems += neutrality_problems(file_id, text, list(spec.rename))
            path = out_dir / f"{spec.base_id}_{state}.sol"
            write_text_lf(path, text)
            diff = difflib.unified_diff(texts["S1"].splitlines(keepends=True),
                                        text.splitlines(keepends=True),
                                        fromfile=f"{spec.base_id}_S1.sol",
                                        tofile=f"{spec.base_id}_{state}.sol")
            write_text_lf(diff_dir / f"{spec.base_id}_{state}.diff", "".join(diff))
            rows.append(ManifestRow(
                file_id=file_id, arm="overflow", base_id=spec.base_id, source_file=spec.source,
                state=state, label=sd.label, era=sd.era, protection=sd.protection,
                solc_version=version_for_source(text, post08), path=path.relative_to(cfg.root).as_posix(),
                sha256=sha256_text(text), labelled_functions=funcs, n_lines=text.count("\n"),
            ))
    return rows, problems


def build_reentrancy(cfg: Config, out_dir: Path) -> tuple[list[ManifestRow], list[str]]:
    rows, problems = [], []
    labels = cfg.states.reentrancy
    post08 = cfg.tools.solc.post08_version
    for idx, name in enumerate(cfg.sources.p05_suite.pairs or [], start=1):
        pair_id = f"r{idx:02d}"
        for state, src_path, label in (("vulnerable", p05_pair(cfg, name)[0], labels.vulnerable_label),
                                       ("fixed", p05_pair(cfg, name)[1], labels.fixed_label)):
            if not src_path.is_file():
                problems.append(f"{pair_id}: {src_path} not found (run scripts/fetch_data.py)")
                continue
            text = read_text_lf(src_path)
            path = out_dir / f"{pair_id}_{state}.sol"
            write_text_lf(path, text)
            rows.append(ManifestRow(
                file_id=f"re-{pair_id}-{state}", arm="reentrancy", base_id=pair_id,
                source_file=src_path.name, state=state, label=label, era="post08",
                protection="p05_pair", solc_version=version_for_source(text, post08),
                path=path.relative_to(cfg.root).as_posix(), sha256=sha256_text(text),
                labelled_functions="", n_lines=text.count("\n") + (0 if text.endswith("\n") else 1),
            ))
    return rows, problems


def compare(built: list[ManifestRow], committed: list[ManifestRow]) -> list[str]:
    a = {r.file_id: r.model_dump() for r in built}
    b = {r.file_id: r.model_dump() for r in committed}
    out = [f"only in build: {k}" for k in sorted(a.keys() - b.keys())]
    out += [f"only in committed manifest: {k}" for k in sorted(b.keys() - a.keys())]
    for k in sorted(a.keys() & b.keys()):
        for col, val in a[k].items():
            if b[k][col] != val:
                out.append(f"{k}: {col} built={val!r} manifest={b[k][col]!r}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="compare with data/manifest.csv instead of writing it")
    args = ap.parse_args()

    cfg = load_config(apply_env=False)
    build = cfg.path("build")
    for sub in ("overflow", "reentrancy", "diffs"):
        shutil.rmtree(build / sub, ignore_errors=True)

    ov_rows, ov_problems = build_overflow(cfg, build / "overflow", build / "diffs")
    re_rows, re_problems = build_reentrancy(cfg, build / "reentrancy")
    problems = ov_problems + re_problems
    if problems:
        print("BUILD FAILED:", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 1

    rows = ov_rows + re_rows
    n_bases = len({r.base_id for r in ov_rows})
    print(f"built {len(ov_rows)} overflow files ({n_bases} bases x {len(cfg.states.states)} states) "
          f"and {len(re_rows)} reentrancy files ({len(re_rows) // 2} pairs)")

    manifest_path = cfg.path("manifest")
    if args.check:
        if not manifest_path.is_file():
            print(f"no committed manifest at {manifest_path}", file=sys.stderr)
            return 1
        diffs = compare(rows, read_manifest(manifest_path))
        if diffs:
            print("MANIFEST MISMATCH:", file=sys.stderr)
            for d in diffs:
                print("  " + d, file=sys.stderr)
            return 1
        print(f"check OK: all {len(rows)} files match {manifest_path.relative_to(cfg.root).as_posix()}")
    else:
        write_manifest(rows, manifest_path)
        print(f"wrote {manifest_path.relative_to(cfg.root).as_posix()} ({len(rows)} rows; commit it)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
