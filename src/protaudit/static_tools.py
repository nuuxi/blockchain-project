"""Slither and Mythril: build commands and parse their JSON output (owner: Member B).

Both tools map to the project's closed labels:
  Slither  reentrancy-eth / reentrancy-no-eth  -> reentrancy     (no overflow detector: n/a)
  Mythril  SWC-107 -> reentrancy;  SWC-101 -> integer_overflow
Parsing is kept separate from running, so it can be tested without the tools installed.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

from protaudit.solc import parse_version


# ---------------------------------------------------------------- Slither
def utf8_env() -> dict:
    """Environment for child Python processes: UTF-8 output on Windows too."""
    import os
    return {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}


def slither_command(file_name: str, solc_path: str, detectors: list[str]) -> list[str]:
    """Run from the file's folder; JSON report on stdout. Uses this Python's Slither install."""
    return [sys.executable, "-m", "slither", file_name, "--solc", solc_path, "--detect", ",".join(detectors),
            "--json", "-", "--disable-color"]


def parse_slither(stdout: str, reentrancy_detectors: list[str]) -> dict:
    """Summary of a Slither --json report. Slither's exit code is not used: it is non-zero
    whenever something is found."""
    blob = _json_object(stdout)
    if blob is None:
        return {"success": False, "error": "no JSON report from Slither", "checks": [], "findings": []}
    if not blob.get("success", False):
        return {"success": False, "error": str(blob.get("error") or "Slither reported failure"),
                "checks": [], "findings": []}
    detectors = (blob.get("results") or {}).get("detectors") or []
    findings = [{
        "check": d.get("check"),
        "impact": d.get("impact"),
        "confidence": d.get("confidence"),
        "description": (d.get("description") or "").strip().split("\n")[0][:300],
    } for d in detectors]
    checks = sorted({f["check"] for f in findings if f["check"]})
    labels = ["reentrancy"] if set(checks) & set(reentrancy_detectors) else []
    return {"success": True, "error": None, "checks": checks, "findings": findings,
            "verdict": labels or ["none"]}


# ---------------------------------------------------------------- bytecode for Mythril
def bytecode_command(solc_path: str, file_name: str, solc_version: str,
                     evm_version_post08: Optional[str]) -> list[str]:
    cmd = [solc_path, "--combined-json", "bin", file_name]
    if evm_version_post08 and parse_version(solc_version) >= (0, 8, 0):
        cmd[1:1] = ["--evm-version", evm_version_post08]
    return cmd


def pick_contract_bytecode(combined_json: str) -> tuple[str, str]:
    """(contract name, creation bytecode) of the analysed contract: `C` if present (overflow
    variants, where SafeMath may be a second contract), otherwise the file's only contract."""
    data = json.loads(combined_json)
    contracts = {}
    for key, val in (data.get("contracts") or {}).items():
        name = key.split(":")[-1]
        if val.get("bin"):
            contracts[name] = val["bin"]
    if "C" in contracts:
        return "C", contracts["C"]
    if len(contracts) == 1:
        return next(iter(contracts.items()))
    raise ValueError(f"cannot choose the analysed contract among {sorted(contracts)}")


def compile_bytecode(solc_path: str, source_path: Path, solc_version: str,
                     evm_version_post08: Optional[str], timeout_s: int = 120) -> tuple[str, str]:
    proc = subprocess.run(bytecode_command(solc_path, source_path.name, solc_version, evm_version_post08),
                          cwd=source_path.parent, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout_s)
    if proc.returncode != 0:
        raise RuntimeError(f"solc failed for {source_path.name}: {proc.stderr.strip()[:500]}")
    return pick_contract_bytecode(proc.stdout)


# ---------------------------------------------------------------- Mythril
def docker_path(path: Path) -> str:
    """Absolute host path in the form `docker run -v` accepts on Windows and Linux."""
    return str(Path(path).resolve())


def mythril_command(image: str, host_dir: Path, code_file: str, execution_timeout_s: int,
                    transaction_count: int) -> list[str]:
    return ["docker", "run", "--rm", "-v", f"{docker_path(host_dir)}:/work:ro", image,
            "analyze", "-f", f"/work/{code_file}", "-o", "json",
            "--execution-timeout", str(execution_timeout_s), "-t", str(transaction_count)]


def parse_mythril(stdout: str, overflow_swc: list[str], reentrancy_swc: list[str]) -> dict:
    """Summary of `myth analyze -o json` output. Mythril's exit code is not used: it is
    non-zero whenever issues are found."""
    blob = _json_object(stdout)
    if blob is None:
        return {"success": False, "error": "no JSON report from Mythril", "swc_ids": [], "issues": []}
    if not blob.get("success", False):
        return {"success": False, "error": str(blob.get("error") or "Mythril reported failure"),
                "swc_ids": [], "issues": []}
    issues = [{
        "swc_id": str(i.get("swc-id", "")),
        "title": i.get("title"),
        "severity": i.get("severity"),
        "function": i.get("function"),
    } for i in blob.get("issues") or []]
    swc = sorted({i["swc_id"] for i in issues if i["swc_id"]})
    labels = []
    if set(swc) & set(reentrancy_swc):
        labels.append("reentrancy")
    if set(swc) & set(overflow_swc):
        labels.append("integer_overflow")
    return {"success": True, "error": None, "swc_ids": swc, "issues": issues,
            "verdict": sorted(labels) or ["none"]}


def _json_object(text: str) -> Optional[dict]:
    """The JSON object in a tool's stdout (tools sometimes print log lines before it)."""
    text = (text or "").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None
