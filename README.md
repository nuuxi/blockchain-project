# llm-overflow-protection-audit

Code and data pipeline for the CSCI 435 Research Track paper
*Does an LLM Auditor Follow the Protection? Integer Overflow Verdicts Across Solidity Compiler Versions and SafeMath.*

**Research question.** Does an LLM auditor's integer overflow/underflow verdict follow the actual protection of the code when the same arithmetic is presented in five protection states (S1 pre-0.8 unprotected, S2 SafeMath applied, S3 SafeMath present but not applied, S4 0.8 checked, S5 0.8 `unchecked`), and how does it compare with Mythril on the same files? A second arm compares the LLM, Slither and Mythril on 8 reentrancy vulnerable/fixed pairs from P05.

> Status: Step 1 (skeleton and configuration). Later steps add the data builder, the runners and the analysis; this README is completed in Step 4.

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

## Setup (Step 1)

Python 3.11 or 3.12 is recommended.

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

## AI use

AI assistance was used to understand papers, improve wording and help debug or draft code. Every file was reviewed, run and committed by our team members listed in `AUTHORS.md`, who can explain it. This is also declared in the paper's acknowledgements.

## Licence

MIT for our code and specifications (`LICENSE`). Third-party contracts are not redistributed; see `data/README.md`.
