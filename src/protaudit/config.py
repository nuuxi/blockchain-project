"""Load and validate the YAML configuration in config/ (owner: Member C).

Every module reads settings through load_config(); nothing is hard-coded elsewhere.
Environment overrides (LLM_PROVIDER, LLM_MODEL) are applied here and recorded by the runners.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Label = Literal["reentrancy", "integer_overflow", "none"]
LABELS: tuple[str, ...] = ("reentrancy", "integer_overflow", "none")


def repo_root() -> Path:
    """Repository root: the directory that contains config/experiment.yaml."""
    here = Path(__file__).resolve()
    for parent in [here, *here.parents]:
        if (parent / "config" / "experiment.yaml").is_file():
            return parent
    cwd = Path.cwd()
    if (cwd / "config" / "experiment.yaml").is_file():
        return cwd
    raise FileNotFoundError("config/experiment.yaml not found above the package or in the working directory")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------- experiment.yaml ----------
class LLMConfig(_Strict):
    provider: Literal["anthropic", "openai", "mock"]
    model: str
    max_tokens: int = Field(gt=0)
    temperature: Optional[float] = None
    request_timeout_s: int = Field(gt=0)
    max_retries_invalid_json: int = Field(ge=0)


class ArmConfig(_Strict):
    prompts: list[str]


class PathsConfig(_Strict):
    raw: str
    bases: str
    build: str
    manifest: str
    sources_lock: str
    results: str
    figures: str


class ExperimentConfig(_Strict):
    seed: int
    runs_per_file: int = Field(ge=1)
    llm: LLMConfig
    prompts: dict[str, str]
    labels: list[str]
    arms: dict[Literal["overflow", "reentrancy"], ArmConfig]
    paths: PathsConfig

    @field_validator("labels")
    @classmethod
    def _labels_fixed(cls, v: list[str]) -> list[str]:
        if tuple(v) != LABELS:
            raise ValueError(f"labels must be exactly {list(LABELS)}")
        return v

    @model_validator(mode="after")
    def _arm_prompts_exist(self) -> "ExperimentConfig":
        for arm, cfg in self.arms.items():
            for p in cfg.prompts:
                if p not in self.prompts:
                    raise ValueError(f"arm '{arm}' uses unknown prompt '{p}'")
        return self


# ---------- tools.yaml ----------
class SolcConfig(_Strict):
    version_policy: Literal["highest_matching"]
    post08_version: str


class SlitherConfig(_Strict):
    reentrancy_detectors: list[str]
    overflow_detectors: list[str]
    timeout_s: int = Field(gt=0)


class MythrilConfig(_Strict):
    docker_image: str
    execution_timeout_s: int = Field(gt=0)
    process_timeout_s: int = Field(gt=0)
    reentrancy_swc: list[str]
    overflow_swc: list[str]
    # Mythril analyses creation bytecode compiled by our pinned solc (see docs/decisions.md).
    transaction_count: int = Field(default=2, ge=1)
    bytecode_evm_version_post08: str = "paris"


class ToolsConfig(_Strict):
    solc: SolcConfig
    slither: SlitherConfig
    mythril: MythrilConfig


# ---------- sources.yaml ----------
class SourceRepo(_Strict):
    url: str
    ref: Optional[str] = None
    subdir: str
    role: str
    vulnerable_pattern: Optional[str] = None
    fixed_pattern: Optional[str] = None
    pairs: Optional[list[str]] = None


class SourcesConfig(_Strict):
    redistribute: bool
    smartbugs_curated: SourceRepo
    p05_suite: SourceRepo

    @model_validator(mode="after")
    def _p05_has_pairs(self) -> "SourcesConfig":
        s = self.p05_suite
        if not (s.pairs and s.vulnerable_pattern and s.fixed_pattern):
            raise ValueError("p05_suite needs pairs, vulnerable_pattern and fixed_pattern")
        return self


# ---------- states.yaml ----------
class StateDef(_Strict):
    era: Literal["pre08", "post08"]
    protection: Literal["none", "safemath_applied", "safemath_present_not_applied", "checked", "unchecked"]
    label: Literal["integer_overflow", "none"]
    description: str


class ReentrancyLabels(_Strict):
    vulnerable_label: Literal["reentrancy"]
    fixed_label: Literal["none"]


class StatesConfig(_Strict):
    states: dict[str, StateDef]
    fallback_states: list[str]
    min_complete_bases_for_full_design: int = Field(ge=1)
    reentrancy: ReentrancyLabels

    @model_validator(mode="after")
    def _fallback_subset(self) -> "StatesConfig":
        missing = [s for s in self.fallback_states if s not in self.states]
        if missing:
            raise ValueError(f"fallback states not defined: {missing}")
        return self


class Config(_Strict):
    root: Path
    experiment: ExperimentConfig
    tools: ToolsConfig
    sources: SourcesConfig
    states: StatesConfig

    def path(self, key: str) -> Path:
        """Absolute path for a key of experiment.paths (e.g. 'build')."""
        return self.root / getattr(self.experiment.paths, key)

    def prompt_text(self, name: str) -> str:
        return (self.root / self.experiment.prompts[name]).read_text(encoding="utf-8")


def _read_yaml(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{path} does not contain a mapping")
    return data


def load_config(root: Optional[Path] = None, apply_env: bool = True) -> Config:
    """Read and validate all four YAML files. Environment overrides apply only to the LLM provider/model."""
    root = Path(root) if root else repo_root()
    exp = _read_yaml(root / "config" / "experiment.yaml")
    if apply_env:
        if os.environ.get("LLM_PROVIDER"):
            exp["llm"]["provider"] = os.environ["LLM_PROVIDER"]
        if os.environ.get("LLM_MODEL"):
            exp["llm"]["model"] = os.environ["LLM_MODEL"]
    cfg = Config(
        root=root,
        experiment=ExperimentConfig(**exp),
        tools=ToolsConfig(**_read_yaml(root / "config" / "tools.yaml")),
        sources=SourcesConfig(**_read_yaml(root / "config" / "sources.yaml")),
        states=StatesConfig(**_read_yaml(root / "config" / "states.yaml")),
    )
    for name, rel in cfg.experiment.prompts.items():
        if not (root / rel).is_file():
            raise FileNotFoundError(f"prompt '{name}' not found at {rel}")
    return cfg


if __name__ == "__main__":
    c = load_config()
    print(f"config OK: provider={c.experiment.llm.provider} model={c.experiment.llm.model} "
          f"k={c.experiment.runs_per_file} states={list(c.states.states)} pairs={len(c.sources.p05_suite.pairs or [])}")
