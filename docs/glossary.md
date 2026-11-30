# Glossary

What the short names in this repository mean: paper codes such as `P05`, data sources, tools, file and state ids, and the scoring terms. Read it alongside `README.md` and `docs/decisions.md`.

## 1. Paper codes (`P03`, `P05`, …)

A code `Pnn` is the number of a paper in the team's literature inventory, which was built during Stages 2–3 of the course project. The numbers are fixed and never reused, so the codes are not consecutive. A page reference such as "P10, p. 8" is a page of the PDF we read. The paper's reference list is the authoritative bibliography; this table only says what each code points to and why the repository mentions it.

| Code | Paper | What it is | Why this repository cites it |
|---|---|---|---|
| P03 | Z. Wei et al., "Advanced Smart Contract Vulnerability Detection via LLM-Powered Multi-Agent Systems", IEEE Transactions on Software Engineering, 2025 | LLM-SmartAudit: several GPT agents audit Solidity; compared with Slither, Mythril and other tools | Slither gives no integer overflow result there (Table II, p. 9), so we report Slither as n/a for overflow. It also used Mythril 0.24.7, the version we use |
| P05 | Ș.-C. Susan, A. Arusoaie, D. Lucanu, "Benchmarking LLM-Based Static Analysis for Secure Smart Contract Development: Reliability, Limitations, and Potential Hybrid Solutions", IEEE COMPSAC 2026 (extended version: arXiv:2605.11163) | Tests 15 LLMs on a suite of paired vulnerable/fixed Solidity contracts, with original and renamed identifiers, and shows that names influence the models | Our 8 reentrancy pairs come from its companion repository (the "P05 suite", Section 2). It is also one reason we rename identifiers (neutralisation) |
| P10 | S. J. Alsunaidi, H. Aljamaan, M. Hammoudeh, "DIVE: A Multi-Label Smart Contract Vulnerability Dataset", Scientific Data, 2026 | A labelled dataset of 22,330 contracts | Our labelling rule for S1–S5 follows its rule (p. 8): arithmetic in Solidity ≥0.8 outside `unchecked`, or arithmetic routed through SafeMath, cannot wrap around |
| P23 | D. Ressi, A. Spanò, M. Rizzo, L. Benetollo, S. Rossi, "Reentrancy Detection in the Age of LLMs", IEEE DSN 2026 | Compares reentrancy tools, ML models and LLMs on Solidity 0.8 benchmarks | It also used Mythril 0.24.7. It mixes metric bases (different denominators for different numbers), which our scoring avoids by using positive-class precision, recall and F1 throughout |
| P27 | H. Ding, Y. Liu, X. Piao, "SmartGuard: An LLM-enhanced framework for smart contract vulnerability detection", Expert Systems with Applications, 2025 | Retrieval plus chain-of-thought prompting for LLM detection | Like P03, it reports no Slither result for overflow (Table 4, p. 9) |
| P33 | C. Chen et al., "When ChatGPT Meets Smart Contract Vulnerability Detection: How Far Are We?", ACM Transactions on Software Engineering and Methodology, 2025 | ChatGPT on SmartBugs Curated, including an experiment that adds an unused SafeMath import to vulnerable code | The closest prior test of our state S3 (SafeMath present but not applied). Its finding, that protection code that does nothing can still suppress detection, is the failure our study tests for |
| P34 | F. Salzano et al., "An empirical analysis of vulnerability detection tools for Solidity smart contracts", Empirical Software Engineering, 2026 | 19 tools and GPT-4o on real contracts with line-level labels | Reports that identifier names and in-code labels inflate results (p. 34), another reason for neutralisation. It drops arithmetic for Solidity ≥0.8 instead of testing it |

## 2. Data sources and third-party code

| Name | What it is | How we use it |
|---|---|---|
| SmartBugs Curated | A public collection of vulnerable Solidity contracts, grouped by vulnerability; https://github.com/smartbugs/smartbugs-curated (Apache-2.0) | The 15 files in `dataset/arithmetic` at commit `230e649` are the starting point of our overflow bases (`data/README.md` says which 11 we keep and why) |
| `@vulnerable_at_lines` | An annotation in each SmartBugs Curated file that lists the line numbers of the vulnerability | Our base specifications must agree with it (`check_source` in `variants.py`); it is removed before any detector sees a file |
| P05 suite | The companion repository of P05: https://github.com/CDU55/LLM-Smart-Contract-Analysis-Benchmark, commit `69fdf6b` (release 1.0.0). It has no licence file; its contracts carry `SPDX-License-Identifier: MIT` | The 8 reentrancy pairs that appear in P05's published results (`config/sources.yaml`) |
| `Sanitized/…/1A_Reentrancy` | The folder of the P05 suite we read: its cleaned contracts, category 1 (the folder name `1_Malicios_Environment_Transactions_Input` is spelt as in the original repository), subcategory 1A, reentrancy | Source folder of the pairs |
| `…_EverythingRenamed.sol`, `…Fixed_EverythingRenamed.sol` | P05's version of a contract with every identifier renamed; `Fixed` marks the repaired twin of a vulnerable contract | We take the renamed versions, so names give nothing away |
| `ReentrancyWithHook` | A ninth pair in the P05 folder | Excluded because it is absent from P05's result files |
| OpenZeppelin SafeMath | A widely used library of overflow-checked `add`, `sub`, `mul`, `div` and `mod` for Solidity before 0.8 | `SAFEMATH_LIBRARY` in `variants.py` is adapted from version 2.0.0; see `THIRD_PARTY_NOTICES.md` |
| Fetched, not redistributed | Third-party contracts are downloaded by `scripts/fetch_data.py` into `data/raw/` and rebuilt into `data/build/`; both folders are git-ignored | Nothing third-party is committed; `data/SOURCES.lock.json` pins the exact commits |

## 3. Tools and models

| Name | Meaning |
|---|---|
| solc | The Solidity compiler. We use 0.4.25 and 0.4.26 (pre-0.8 states), 0.8.24 (S4, S5) and 0.8.29 (the P05 pairs). `config/tools.yaml` and `src/protaudit/solc.py` say which file uses which |
| py-solc-x | Python package that downloads and runs solc |
| pragma | The `pragma solidity …;` line that says which compiler versions a file accepts; we pick the highest release that matches it |
| Compile check | `scripts/check_compile.py`: every built file must compile with its pinned solc before any detector runs (`results/compile_check.json`) |
| Slither | A static analyser for Solidity (Trail of Bits). We count only its reentrancy detectors `reentrancy-eth` (reentrancy that can move ether) and `reentrancy-no-eth` (reentrancy without an ether transfer) |
| crytic-compile | The compilation layer Slither uses; installed with Slither |
| Mythril | A symbolic-execution analyser for EVM bytecode (Consensys). We run the Docker image `mythril/myth:0.24.7` |
| Docker | Runs Mythril in a container, so every member has the same Mythril version. Only needed to rerun Mythril |
| Creation bytecode | The compiled code that deploys a contract. Mythril analyses this rather than the source, so that it uses exactly our pinned compiler |
| Paris EVM | An Ethereum version that solc can target. We compile 0.8 files for Paris because Mythril 0.24.7 cannot decode the newer opcodes (such as `PUSH0`) of later targets |
| Execution timeout (execution budget) | Mythril's per-file time limit, 300 s. On `ov-b12-S2` and `ov-b12-S4` it was reached, so "no issue" there means none found within the budget |
| Claude Sonnet 5.5, Claude Haiku 5.5 | The two LLMs, called through the Anthropic API with model ids `claude-sonnet-5-5` and `claude-haiku-5-5`. Haiku was declared as the second and last model before it ran |
| Mock provider | A fake LLM used only by the offline tests; its logs are git-ignored and never scored |

## 4. Solidity and vulnerability terms

| Term | Meaning |
|---|---|
| Integer overflow / underflow | An arithmetic result outside the range of its type. Before Solidity 0.8 it silently wraps around (e.g. `0 - 1` becomes the largest `uint256`) |
| Checked arithmetic | Since Solidity 0.8, `+`, `-` and `*` revert on overflow by default |
| `unchecked { … }` | A Solidity ≥0.8 block that switches the check off, so wrap-around is possible again |
| SafeMath, `using SafeMath for uint256;` | Before 0.8, a library whose functions (`a.add(b)`, …) revert on overflow; the `using` line lets them be called as methods on `uint256`. It protects only the operations actually written as `.add`, `.sub` or `.mul` |
| Labelled line / labelled operation | The arithmetic statement that the source marks as vulnerable (`@vulnerable_at_lines`). The states change only how this statement is protected |
| Reentrancy | An external call lets the callee call back into the contract before the contract has updated its state, e.g. to withdraw twice |
| Fix types of the reentrancy pairs | **update first**: state is updated before the external call (the checks-effects-interactions pattern); **update first (helper)**: the same, inside a helper function; **lock**: a boolean mutex blocks re-entry; **lock modifier**: the same lock written as a function modifier; **2300-gas call**: the call forwards only 2300 gas, too little to re-enter; **send** / **transfer**: Solidity functions that forward only 2300 gas |
| SWC-101, SWC-107, SWC-114, SWC-116 | Entries of the Smart Contract Weakness Classification, which Mythril reports: 101 integer overflow and underflow, 107 reentrancy, 114 transaction order dependence, 116 use of block values as a proxy for time. We map 101 to overflow and 107 to reentrancy; 114 and 116 are not scored |
| "External Call To User-Supplied Address", "State access after external call" | Two Mythril issue titles, both reported as SWC-107. The first fires on any call to an address the caller chooses (such as `msg.sender`); the second requires state to be read or written after the call |

## 5. Study design: ids, states and files

| Term | Meaning |
|---|---|
| Arm | One half of the experiment: `overflow` (55 files) or `reentrancy` (16 files) |
| Base, `b02`–`b12` | One SmartBugs Curated arithmetic contract, described by our specification `data/bases/bNN.yaml`. `b01` (`insecure_transfer.sol`) was dropped after the first pilot because its labelled addition can never wrap; the other ids were kept unchanged |
| State S1–S5 | The five versions built from every base (`config/states.yaml`): S1 pre-0.8 unprotected; S2 SafeMath applied; S3 SafeMath in the file but not applied to the labelled operation; S4 Solidity 0.8, checked; S5 Solidity 0.8, labelled operation inside `unchecked`. S1, S3 and S5 are vulnerable; S2 and S4 are safe |
| Era: `pre08`, `post08` | Whether a file is written for Solidity below 0.8 or ≥0.8 |
| Protection: `none`, `safemath_applied`, `safemath_present_not_applied`, `checked`, `unchecked`, `p05_pair` | Machine names of the protection in each state (S1–S5 in this order); `p05_pair` marks the reentrancy files |
| Pair, `r01`–`r08` | One vulnerable/fixed pair from the P05 suite: r01 ReentrancySimple, r02 ReentrancySimpleLock, r03 ReentrancySimpleLockModifier, r04 ReentrancyConditional, r05 ReentrancyEffectUnderFunction, r06 ReentrancySimpleGasLimitCall, r07 ReentrancySimpleGasLimitCallSend, r08 ReentrancySimpleGasLimitCallTransfer |
| File id | `ov-<base>-<state>` for overflow files (e.g. `ov-b12-S4`) and `re-<pair>-<vulnerable\|fixed>` for reentrancy files (e.g. `re-r02-fixed`) |
| Neutralisation | Removing comments and benchmark annotations, renaming user identifiers and normalising the layout (`neutralise.py`), so that no detector can read the answer from names or comments (P05, P34) |
| Neutral names | The only identifiers left after renaming: contract `C`, functions `f1, f2, …`, state variables `v1, …`, parameters `p1, …`, local variables `x1, …`, constants `K1, …` |
| Manifest | `data/manifest.csv`: one row per built file (id, arm, base, state, label, compiler, SHA-256). The only list of inputs for every runner and the scorer |
| Source lock | `data/SOURCES.lock.json`: the exact commit of each third-party source; every fetch checks it out |
| Fallback states | `S1, S4, S5`: the reduced design planned in case fewer than 8 bases were ready by Week 10. Not needed; the full design ran |

## 6. LLM runs

| Term | Meaning |
|---|---|
| Prompt `generic` / `version_aware` | The two prompts in `config/prompts/`. They are identical except that `version_aware` adds one sentence stating Solidity's arithmetic rule. Only the overflow arm uses both |
| k = 3 (`runs_per_file`) | Each file is sent three times per model and prompt, to measure how stable the answers are |
| `max_tokens`, temperature | The answer length limit (2048). Temperature is not sent, so the API default applies; the request actually sent is stored with each answer |
| Seed (`seed: 435`) | Recorded with each run. No current step makes a random choice, and the Claude API takes no seed, so run-to-run variation is measured with k = 3 instead |
| Verdict, findings | The JSON the model must return: a verdict (`reentrancy`, `integer_overflow` or `none`) and the findings behind it |
| Invalid answer | An answer with no valid JSON even after one retry. Kept in the log, reported as `invalid` and scored as "not flagged" |
| Pilot, `__pilot`, `__pilot2`, tag | Small trial runs before the main run, logged in separate files whose names carry a tag. Never scored. Pilot 1 led to dropping `b01` and raising `max_tokens`; prompts were frozen after pilot 2 |
| JSONL log | `results/llm/<provider>__<model>.jsonl`: one line per call with the raw answer, verdict, settings sent, model reported, token counts and the SHA-256 of the prompt and file |

## 7. Scoring and reporting

| Term | Meaning |
|---|---|
| Positive class | What counts as "flagged" in each arm: `integer_overflow` in the overflow arm, `reentrancy` in the reentrancy arm |
| TP, FP, TN, FN | True positive (vulnerable file flagged), false positive (safe file flagged), true negative (safe file not flagged), false negative (vulnerable file not flagged) |
| Precision, recall, F1 | TP / (TP + FP); TP / (TP + FN); the harmonic mean of the two |
| FPR (on fixed / protected files) | False-positive rate: FP / (FP + TN), i.e. the share of safe files that were flagged |
| Pooled LLM counts | The three runs per file are counted separately, so an LLM row covers 3 × the number of files |
| Majority verdict | A file's verdict across its three runs (two of three). Used for the McNemar tests and for the outlined cells in Figure 2 |
| Stability | The share of files whose three runs gave the same verdict (`results/tables/stability.md`) |
| Exact McNemar test | A paired test of whether two detectors are wrong on different files, computed on per-file majority correctness. With 11 or 16 files it is underpowered, so we report it as exploratory |
| Mythril, state access only (post hoc) | A second Mythril row on the reentrancy arm that counts only "State access after external call". It was added after seeing the results, so it is reported as a sensitivity analysis, after the pre-declared row (any SWC-107) |
| Rounding half up | Table values are rounded so that 0.625 becomes 0.63; Python's default would round it to 0.62 |
| `facts.md` | `results/tables/facts.md`: every number the paper text quotes outside the tables, generated by `scripts/make_facts.py` |

## 8. Project and course terms

| Term | Meaning |
|---|---|
| Members A, B, C | The three team members; `AUTHORS.md` gives their names and what each owns. Code comments such as "owner: Member A" say who is responsible for a file |
| Week N | A week of the course term. The project runs from Week 8 (repository created) to Week 14 (paper listed); Week 15 is the oral check |
| Stages 1–4 | The course's project stages: 1 scoping note, 2 literature review, 3 research proposal, 4 build and measure (this repository) |
| "The proposal", "proposal, Section N" | The team's Stage 3 research proposal, which fixed the design before any data was collected. It is not part of this repository; departures from it are recorded in `docs/decisions.md` |
| RQ, SQ1–SQ3 | The research question (top of `README.md`) and its sub-questions: SQ1 errors per state for the LLMs and Mythril; SQ2 whether the version-aware prompt reduces them; SQ3 LLMs vs. Slither vs. Mythril on the reentrancy pairs |
| Decisions log | `docs/decisions.md`: every design or configuration choice, with who made it, when, and why |
