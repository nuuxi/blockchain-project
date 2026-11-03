"""Tests for protaudit.static_tools (owner: Member B). No Slither, solc or Docker needed."""
import json
from pathlib import Path

import pytest

from protaudit.static_tools import (bytecode_command, mythril_command, parse_mythril, parse_slither,
                                    pick_contract_bytecode, slither_command)

REENT = ["reentrancy-eth", "reentrancy-no-eth"]


def _slither_report(checks, success=True, error=None):
    return json.dumps({"success": success, "error": error, "results": {"detectors": [
        {"check": c, "impact": "High", "confidence": "Medium",
         "description": f"Reentrancy in C.withdraw() ({c})\n\tExternal calls: ..."} for c in checks]}})


def test_slither_reentrancy_found():
    out = parse_slither("INFO:Detectors:\n" + _slither_report(["reentrancy-eth"]), REENT)
    assert out["success"] and out["verdict"] == ["reentrancy"] and out["checks"] == ["reentrancy-eth"]
    assert "\n" not in out["findings"][0]["description"]


def test_slither_clean_and_other_checks():
    assert parse_slither(_slither_report([]), REENT)["verdict"] == ["none"]
    assert parse_slither(_slither_report(["reentrancy-benign"]), REENT)["verdict"] == ["none"]


def test_slither_failure_and_garbage():
    assert not parse_slither(_slither_report([], success=False, error="compile error"), REENT)["success"]
    assert not parse_slither("Traceback ...", REENT)["success"]


def test_slither_command_uses_this_python():
    cmd = slither_command("r01_fixed.sol", "/x/solc", REENT)
    assert cmd[1:3] == ["-m", "slither"]
    assert cmd[cmd.index("--detect") + 1] == "reentrancy-eth,reentrancy-no-eth"
    assert cmd[cmd.index("--json") + 1] == "-"


def _myth(issues, success=True, error=None):
    return json.dumps({"success": success, "error": error, "issues": [
        {"swc-id": s, "title": t, "severity": "High", "function": "f1(uint256)"} for s, t in issues]})


def test_mythril_mapping():
    both = parse_mythril(_myth([("101", "Integer Arithmetic Bugs"), ("107", "State access after external call")]),
                         ["101"], ["107"])
    assert both["verdict"] == ["integer_overflow", "reentrancy"] and both["swc_ids"] == ["101", "107"]
    other = parse_mythril(_myth([("110", "Exception State")]), ["101"], ["107"])
    assert other["verdict"] == ["none"] and other["swc_ids"] == ["110"]
    assert parse_mythril(_myth([]), ["101"], ["107"])["verdict"] == ["none"]


def test_mythril_failure():
    assert not parse_mythril(_myth([], success=False, error="solver crashed"), ["101"], ["107"])["success"]
    assert not parse_mythril("", ["101"], ["107"])["success"]


def test_pick_contract():
    combined = {"contracts": {"b01_S2.sol:SafeMath": {"bin": "aa"}, "b01_S2.sol:C": {"bin": "6080"}}}
    assert pick_contract_bytecode(json.dumps(combined)) == ("C", "6080")
    single = {"contracts": {"r01_fixed.sol:C11A61": {"bin": "6080ff"}}}
    assert pick_contract_bytecode(json.dumps(single)) == ("C11A61", "6080ff")
    two = {"contracts": {"x.sol:A": {"bin": "01"}, "x.sol:B": {"bin": "02"}}}
    with pytest.raises(ValueError):
        pick_contract_bytecode(json.dumps(two))


def test_bytecode_command_sets_evm_only_for_post08():
    assert "--evm-version" not in bytecode_command("solc", "a.sol", "0.4.26", "paris")
    cmd = bytecode_command("solc", "a.sol", "0.8.24", "paris")
    assert cmd[1:3] == ["--evm-version", "paris"] and cmd[-1] == "a.sol"


def test_mythril_command(tmp_path):
    cmd = mythril_command("mythril/myth:0.24.7", tmp_path, "ov-b01-S1.hex", 300, 2)
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert cmd[4] == f"{Path(tmp_path).resolve()}:/work:ro"
    assert cmd[5:7] == ["mythril/myth:0.24.7", "analyze"]
    assert cmd[cmd.index("-f") + 1] == "/work/ov-b01-S1.hex"
    assert cmd[cmd.index("--execution-timeout") + 1] == "300" and cmd[cmd.index("-t") + 1] == "2"
