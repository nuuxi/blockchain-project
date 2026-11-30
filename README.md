# blockchain-project

Code, data pipeline and results for the CSCI 435 Research Track paper
*Does an LLM Auditor Follow the Protection? Integer Overflow Verdicts Across Solidity Compiler Versions and SafeMath.*

**Research question.** Does an LLM auditor's integer overflow/underflow verdict follow the actual protection of the code when the same arithmetic is presented in five protection states, and how does it compare with Mythril on the same files? A second arm compares the LLMs, Slither and Mythril on 8 reentrancy vulnerable/fixed pairs from P05.

| State | Code | Label |
|---|---|---|
| S1 | pre-0.8, unprotected | vulnerable |
| S2 | pre-0.8, SafeMath applied to the operation | safe |
| S3 | pre-0.8, SafeMath in the file but not applied to the operation | vulnerable |
| S4 | Solidity ≥0.8, checked arithmetic | safe from wrap-around |
| S5 | Solidity ≥0.8, operation inside `unchecked { }` | vulnerable |

**Design.** 11 bases from SmartBugs Curated `arithmetic` × 5 states = 55 overflow files; 8 pairs from P05 = 16 reentrancy files; 71 files in all, every one compiled with its pinned solc. LLMs: Claude Sonnet 5.5 and Claude Haiku 5.5 (second model declared before its run), two prompts (generic, version-aware), k = 3 runs. Tools: Slither (reentrancy files) and Mythril 0.24.7 in Docker (all files, creation bytecode). Every decision and its reason is in `docs/decisions.md`; codes such as P05, ids such as `ov-b12-S4` and other terms are explained in `docs/glossary.md`.

## Results

All numbers are produced by scripts from the committed logs; nothing in these files is typed by hand.

- Table 1 (overflow by state): `results/tables/table1_overflow.md` (LaTeX: `.tex`)
- Table 2 (reentrancy): `results/tables/table2_reentrancy.md` (LaTeX: `.tex`)
- Stability across runs: `results/tables/stability.md`
- Exploratory exact McNemar tests: `results/tables/paired_tests.md`
- Figure 1 (overflow by state): `figures/fig1_overflow_flag_rate.pdf` / `.png`
- Figure 2 (reentrancy by file and fix): `figures/fig2_reentrancy_by_file.pdf` / `.png`
- Every other number quoted in the text (input counts, run dates, retries, tokens, tool versions, Mythril timeouts and issue titles): `results/tables/facts.md` (and `facts.json`)
- Raw scores: `results/scores/*.csv`; logs: `results/llm/`, `results/slither/`, `results/mythril/`

![Figure 1: share of calls that flagged integer overflow, per detector and protection state](figures/fig1_overflow_flag_rate.png)

![Figure 2: reentrancy verdict per detector and file; each fixed file is labelled with its protection mechanism](figures/fig2_reentrancy_by_file.png)

## Layout

```
config/          experiment, tool, source and state settings; the two prompts
src/protaudit/   package code (config, data builder, runners, scoring, tables, figure)
scripts/         command-line entry points, one per pipeline step
data/            source lock, base specifications, manifest (third-party contracts are fetched, not committed)
results/         detector logs, scores and tables (committed)
figures/         figures produced by scripts only
notebooks/       exploratory analysis (not used to produce paper numbers)
docs/            decisions log; glossary of paper codes (P05, …), ids and terms
tests/           pytest suite (no network, API key or Docker needed)
```

## Reproduce from a clean clone

Python 3.13, git and network access. Tested on Windows 10 (PowerShell, shown below); py-solc-x installs solc on Linux, macOS and Windows, and on Linux/macOS you activate the environment with `source .venv/bin/activate`.

```powershell
git clone https://github.com/nuuxi/blockchain-project.git
cd blockchain-project
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
pytest -q                                  # all tests pass

# 1. Data: fetch the pinned sources, rebuild the 71 input files, check them against the manifest
python scripts/fetch_data.py
python scripts/build_dataset.py --check    # "check OK: all 71 files match data/manifest.csv"
python scripts/check_compile.py            # "71/71 files compile; 11 complete bases"

# 2. Paper numbers from the committed logs (no API key or Docker needed)
python scripts/score.py
python scripts/make_tables.py
python scripts/make_figures.py
python scripts/make_facts.py
git status                                 # tables, figures and facts unchanged; only timestamps in
                                           # results/scores/summary.json and results/compile_check.json
```

With the pinned package versions, step 2 regenerates every table and figure byte for byte from the committed logs.

### Re-running the detectors (optional)

LLM answers are not deterministic, so a re-run is a new measurement, not a reproduction. Use a tag so the committed logs are left untouched:

```powershell
Copy-Item .env.example .env                # then put your own ANTHROPIC_API_KEY in .env
python scripts/run_llm.py --dry-run
python scripts/run_llm.py --tag rerun                          # Sonnet 5.5, 378 calls
python scripts/run_llm.py --tag rerun --model claude-haiku-5-5 # Haiku 5.5, 378 calls
python scripts/run_slither.py                                  # skips files already in the log
python scripts/run_mythril.py --check                          # needs Docker Desktop running
```

Tagged logs (`<provider>__<model>__<tag>.jsonl`) are never used by `score.py`. Every runner can be stopped and restarted; finished calls are skipped.

## Pipeline commands

| Step | Command | Owner |
|---|---|---|
| Fetch sources | `python scripts/fetch_data.py` | A |
| Build inputs and manifest | `python scripts/build_dataset.py [--check]` | A |
| Compile check | `python scripts/check_compile.py` | B |
| LLM runs | `python scripts/run_llm.py [--model …] [--tag …] [--limit N] [--dry-run]` | C |
| Slither | `python scripts/run_slither.py` | B |
| Mythril | `python scripts/run_mythril.py [--check] [--limit N]` | B |
| Scores | `python scripts/score.py` | C |
| Tables | `python scripts/make_tables.py` | B |
| Figures 1–2 | `python scripts/make_figures.py` | A |
| Facts quoted in the text | `python scripts/make_facts.py` | C |

`make install`, `make test`, `make data`, `make compile`, `make runs` and `make report` run the same commands on Linux/macOS.

## Third-party tools, data and licences

Nothing below is copied into this repository: tools are installed or pulled at the pinned versions, and third-party contracts are fetched by `scripts/fetch_data.py`. Licences are those each project declares for the pinned version; `pip show <package>` prints the licence of an installed Python package.

| Component | Version | Used for | Licence |
|---|---|---|---|
| Slither (`slither-analyzer`) | 0.11.3 | reentrancy detectors, run as a separate program | AGPL-3.0 |
| crytic-compile | 0.3.11 (installed with Slither) | compilation for Slither | AGPL-3.0 |
| Mythril, Docker image `mythril/myth` | 0.24.7 | symbolic analysis of creation bytecode | MIT |
| solc (Solidity compiler) | 0.4.25, 0.4.26, 0.8.24, 0.8.29 | compile check, bytecode for Mythril | GPL-3.0 |
| py-solc-x | 2.0.5 | downloads solc from binaries.soliditylang.org | MIT |
| anthropic (Python SDK) | 0.39.0 | Claude API calls | MIT |
| openai (Python SDK) | 1.54.4 | optional provider, not used for results | Apache-2.0 |
| httpx | 0.27.2 | HTTP client of the SDKs | BSD-3-Clause |
| PyYAML, pydantic, pytest | 6.0.2, 2.9.2, 8.3.3 | configuration, validation, tests | MIT |
| numpy, pandas, scipy, python-dotenv | 2.1.3, 2.2.3, 1.14.1, 1.0.1 | analysis, exact McNemar test, `.env` loading | BSD-3-Clause |
| matplotlib | 3.9.2 | figures | Matplotlib licence (PSF-based) |
| SmartBugs Curated, `dataset/arithmetic` | commit `230e649` | overflow bases (fetched, not redistributed) | Apache-2.0 |
| P05 test suite (Susan, Arusoaie, Lucanu) | commit `69fdf6b` | reentrancy pairs (fetched, not redistributed) | no repository licence; files carry `SPDX-License-Identifier: MIT` |
| Claude Sonnet 5.5, Claude Haiku 5.5 | `claude-sonnet-5-5`, `claude-haiku-5-5` | the LLM auditors (Anthropic API) | Anthropic terms of service |

Our own code is in `src/`, `scripts/` and `tests/`; the base specifications in `data/bases/` are ours. The SafeMath library inserted in states S2 and S3 (`SAFEMATH_LIBRARY` in `src/protaudit/variants.py`) is not ours: it is adapted from SafeMath in OpenZeppelin Contracts v2.0.0 (`add` and `mul` unchanged, `sub` shortened with the same behaviour, `div` and `mod` left out, comments removed). It is MIT-licensed; the copyright notice and licence text are in `THIRD_PARTY_NOTICES.md`.

## AI use

AI assistance was used to understand papers, improve wording and help debug or draft code. Every file was reviewed, run and committed by our team members listed in `AUTHORS.md`, who can explain it. This is also declared in the paper's acknowledgements.

## Licence

MIT for our code and specifications (`LICENSE`). Third-party contracts are not redistributed; see `data/README.md`. SmartBugs Curated is Apache-2.0; the P05 suite has no repository licence.
