# blockchain-project

Code and data pipeline for the CSCI 435 Research Track paper
*Does an LLM Auditor Follow the Protection? Integer Overflow Verdicts Across Solidity Compiler Versions and SafeMath.*

**Research question.** Does an LLM auditor's integer overflow/underflow verdict follow the actual protection of the code when the same arithmetic is presented in five protection states (S1 pre-0.8 unprotected, S2 SafeMath applied, S3 SafeMath present but not applied, S4 0.8 checked, S5 0.8 `unchecked`), and how does it compare with Mythril on the same files? A second arm compares the LLM, Slither and Mythril on 8 reentrancy vulnerable/fixed pairs from P05.

> Status: Step 3 (runners). Step 4 adds scoring, tables and figures; this README is completed in Step 4.

## Layout

```
config/          experiment, tool, source and state settings; the two prompts
src/protaudit/   package code
scripts/         command-line entry points
data/            source lock, base specifications, manifest (third-party contracts are fetched, not committed)
results/         raw detector outputs and scores (committed, small)
figures/         figures produced by scripts only
notebooks/       exploratory analysis (not used to produce paper numbers)
docs/            decisions log
tests/           pytest suite
```

## Setup

Python 3.13 is used by all members.

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
python -m protaudit.config           # prints "config OK: ..."
python -m protaudit.meta             # prints the run metadata block
pytest
```

## Data (Step 2)

Needs git and network access. Third-party contracts are fetched, never committed (`data/README.md`).

```bash
python scripts/fetch_data.py          # clone SmartBugs Curated and the P05 suite at the pinned commits
python scripts/build_dataset.py       # build 60 overflow + 16 reentrancy files, write data/manifest.csv
python scripts/build_dataset.py --check   # in a clean clone: confirm the rebuild matches the manifest
python scripts/check_compile.py       # compile every file with its pinned solc; writes results/compile_check.json
pytest
```

## Runners (Step 3)

The LLM key goes in `.env` (copy `.env.example`; `.env` is git-ignored). Mythril needs Docker Desktop running.

```bash
python scripts/run_llm.py --dry-run          # plan: 408 calls (60 overflow files x 2 prompts x 3 runs + 16 reentrancy x 3)
python scripts/run_llm.py --provider mock    # free offline test of the pipeline (log is git-ignored)
python scripts/run_llm.py --tag pilot --limit 5   # pilot with the real model (separate log)
python scripts/run_llm.py                    # all remaining calls; safe to stop and restart
python scripts/run_slither.py                # Slither on the 16 reentrancy files
python scripts/run_mythril.py --check        # Docker and image check
python scripts/run_mythril.py                # Mythril on all 76 files (bytecode from the pinned solc)
```

Outputs (committed): `results/llm/<provider>__<model>.jsonl` and `.meta.json`, `results/slither/results.jsonl` and `meta.json`, `results/mythril/results.jsonl` and `meta.json`. Every line is one detector call with its raw output, settings and versions.

## AI use

AI assistance was used to understand papers, improve wording and help debug or draft code. Every file was reviewed, run and committed by our team members listed in `AUTHORS.md`, who can explain it. This is also declared in the paper's acknowledgements.

## Licence

MIT for our code and specifications (`LICENSE`). Third-party contracts are not redistributed; see `data/README.md`.
