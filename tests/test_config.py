"""Tests for protaudit.config (owner: Member C)."""
from pathlib import Path

import pytest
import yaml

from protaudit.config import LABELS, load_config, repo_root


def test_repo_root_contains_config():
    assert (repo_root() / "config" / "experiment.yaml").is_file()


def test_config_loads_and_matches_proposal():
    cfg = load_config(apply_env=False)
    exp = cfg.experiment
    assert exp.runs_per_file == 3
    assert tuple(exp.labels) == LABELS
    assert exp.arms["overflow"].prompts == ["generic", "version_aware"]
    assert exp.arms["reentrancy"].prompts == ["generic"]
    assert len(cfg.sources.p05_suite.pairs) == 8
    assert "ReentrancyWithHook" not in cfg.sources.p05_suite.pairs
    assert cfg.sources.redistribute is False


def test_prompts_differ_only_by_the_compiler_rule():
    cfg = load_config(apply_env=False)
    generic = cfg.prompt_text("generic")
    aware = cfg.prompt_text("version_aware")
    rule = ("Compiler rule: From Solidity 0.8.0, arithmetic reverts on overflow except inside "
            "`unchecked`; SafeMath protects only the operations that call it.")
    assert rule in aware and rule not in generic
    assert aware.replace(rule + "\n\n", "") == generic


def test_env_override(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    monkeypatch.setenv("LLM_MODEL", "mock-model")
    cfg = load_config()
    assert cfg.experiment.llm.provider == "mock"
    assert cfg.experiment.llm.model == "mock-model"


def _copy_config(tmp_path: Path) -> Path:
    src = repo_root()
    for rel in ["config/experiment.yaml", "config/tools.yaml", "config/sources.yaml",
                "config/states.yaml", "config/prompts/generic.txt", "config/prompts/version_aware.txt"]:
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((src / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path


def test_unknown_key_is_rejected(tmp_path):
    root = _copy_config(tmp_path)
    p = root / "config" / "experiment.yaml"
    data = yaml.safe_load(p.read_text())
    data["temprature"] = 0  # typo must not be silently ignored
    p.write_text(yaml.safe_dump(data))
    with pytest.raises(Exception):
        load_config(root, apply_env=False)


def test_arm_with_unknown_prompt_is_rejected(tmp_path):
    root = _copy_config(tmp_path)
    p = root / "config" / "experiment.yaml"
    data = yaml.safe_load(p.read_text())
    data["arms"]["overflow"]["prompts"] = ["generic", "does_not_exist"]
    p.write_text(yaml.safe_dump(data))
    with pytest.raises(Exception):
        load_config(root, apply_env=False)
