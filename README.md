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

**Design.** 11 bases from SmartBugs Curated `arithmetic` × 5 states = 55 overflow files; 8 pairs from P05 = 16 reentrancy files; 71 files in all, every one compiled with its pinned solc. LLMs: Claude Sonnet 5.5 and Claude Haiku 5.5 (second model declared before its run), two prompts (generic, version-aware), k = 3 runs. Tools: Slither (reentrancy files) and Mythril 0.24.7 in Docker (all files, creation bytecode). Every decision and its reason is in `docs/decisions.md`.

## Results

All numbers are produced by scripts from the committed logs; nothing in these files is typed by hand.

- Table 1 (overflow by state): `results/tables/table1_overflow.md` (LaTeX: `.tex`)
- Table 2 (reentrancy): `results/tables/table2_reentrancy.md` (LaTeX: `.tex`)
- Stability across runs: `results/tables/stability.md`
- Exploratory exact McNemar tests: `results/tables/paired_tests.md`
- Figure 1: `figures/fig1_overflow_flag_rate.pdf` / `.png`
- Raw scores: `results/scores/*.csv`; logs: `results/llm/`, `results/slither/`, `results/mythril/`

![Figure 1: share of calls that flagged integer overflow, per detector and protection state](figures/fig1_overflow_flag_rate.png)

## Layout

```
config/          experiment, tool, source and state settings; the two prompts
src/protaudit/   package code (config, data builder, runners, scoring, tables, figure)
scripts/         command-line entry points, one per pipeline step
data/            source lock, base specifications, manifest (third-party contracts are fetched, not committed)
results/         detector logs, scores and tables (committed)
figures/         figures produced by scripts only
notebooks/       exploratory analysis (not used to produce paper numbers)
docs/            decisions log
tests/           pytest suite (no network, API key or Docker needed)
```

## Reproduce from a clean clone

Python 3.13, git and network access. Windows PowerShell shown; on Linux/macOS use `source .venv/bin/activate`.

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
git status                                 # tables and figure unchanged; only timestamps in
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
| Figure | `python scripts/make_figures.py` | A |

`make install`, `make test`, `make data`, `make compile`, `make runs` and `make report` run the same commands on Linux/macOS.

## AI use

AI assistance was used to understand papers, improve wording and help debug or draft code. Every file was reviewed, run and committed by our team members listed in `AUTHORS.md`, who can explain it. This is also declared in the paper's acknowledgements.

## Licence

MIT for our code and specifications (`LICENSE`). Third-party contracts are not redistributed; see `data/README.md`. SmartBugs Curated is Apache-2.0; the P05 suite has no repository licence.
