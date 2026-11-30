# Decisions log

Every change to `config/` is recorded here: date, owner, the decision, and why.
These entries become the method and threats-to-validity text of the paper.

| Date | Owner | Decision | Reason / source |
|---|---|---|---|
| Week 8 | Member A | Five protection states S1–S5 with fixed labels (`config/states.yaml`) | Stage 3 proposal, Section 4; label rule from P10, p. 8 |
| Week 8 | Member A | Third-party contracts are fetched, never committed; built variants are rebuilt, never committed | No redistribution licence confirmed (P05 repository has no licence file) |
| Week 8 | Member A | Reentrancy arm uses P05's 8 published pairs; `ReentrancyWithHook` excluded | It is absent from P05's result files |
| Week 8 | Member B | Slither counts only `reentrancy-eth` and `reentrancy-no-eth`; overflow reported as n/a | Slither gives no overflow result in P03 (Table II, p. 9) and P27 (Table 4, p. 9) |
| Week 8 | Member B | Mythril run in Docker, image `mythril/myth:0.24.7`, 300 s execution timeout | One version for all members; P03 and P23 used Mythril 0.24.7 |
| Week 8 | Member C | k = 3 runs per file and prompt; temperature not sent unless the provider accepts it; request actually sent is stored | Stage 3 proposal, Section 4 |
| Week 8 | Member C | Positive-class precision, recall and F1 for every detector | P23 mixes metric bases (Stage 2 notes); we avoid it |
| Week 8 | Member C | Two prompts that differ only by the one-sentence compiler rule | SQ2; checked by `tests/test_config.py` |
| Week 8 | Member B | Python 3.13 for all members | All pinned packages install on 3.13.7 (Windows 10 install check); everyone uses the same minor version |
| Week 9 | Member A | SmartBugs Curated pinned to commit `230e649123477eff332742a59a1c7cc6dc286cab` | Latest commit on 2026-11-29; recorded in `config/sources.yaml` and `data/SOURCES.lock.json` |
| Week 9 | Member A | 12 bases: SmartBugs `arithmetic` minus `integer_overflow_benign_1`, `overflow_single_tx`, `BECToken` | Benign pattern (proposal); half of `overflow_single_tx` is the same benign pattern; `BECToken` is too large to port to five states |
| Week 9 | Member A | Every arithmetic statement of a base is listed; unlabelled ones are protected in S2–S5 | So the protected states really are safe, and S3/S5 differ from S2/S4 only on the labelled lines (checked by `tests/test_bases.py`) |
| Week 9 | Member A | S3 = SafeMath library and `using` present, applied to unlabelled statements only | Matches the proposal's "present but not applied"; P33 tested an unused SafeMath import |
| Week 9 | Member A | Neutralisation: comments removed, user identifiers renamed to C/f/v/p/x/K names, uniform layout | P05 and P34 (p. 34): names and in-code labels inflate results |
| Week 9 | Member A | Built files are written with LF endings and hashed on LF text | Same manifest hashes on Windows and Linux |
| Week 9 | Member B | solc: highest release matching the pragma (0.4.26, or 0.4.25 for an exact pragma); S4/S5 use 0.8.24; P05 pairs 0.8.29 | `config/tools.yaml`; release list fixed in `src/protaudit/solc.py` so the choice needs no network |
| Week 9 | Member C | `data/manifest.csv` is the only list of inputs for every runner and the scorer | One source of truth for file ids, labels and hashes |
| Week 9 | Member B | py-solc-x 2.0.3 → 2.0.5 | 2.0.3 downloads from solc-bin.ethereum.org, which no longer resolves; 2.0.5 uses binaries.soliditylang.org |
| Week 9 | Member B | httpx pinned to 0.27.2 | anthropic 0.39.0 and openai 1.54.4 pass a `proxies` argument that httpx 0.28 removed; the pin keeps the SDK pins working |
| Week 9 | Member B | Mythril analyses the creation bytecode compiled by our pinned solc (Paris EVM for 0.8), not the source | The image cannot download solc (solc-bin.ethereum.org retired); on 0.8 source Mythril enables its overflow module only if the word `unchecked` appears (Mythril changelog 0.23.19); one compiler for every tool |
| Week 9 | Member B | Slither on the 16 reentrancy files; Mythril on all 76 files; tool exit codes ignored, JSON reports parsed | Proposal Section 4; both tools exit non-zero whenever they find something |
| Week 9 | Member C | Every LLM call logged as one JSONL line: raw answer, verdict, sampling settings sent, model reported, token counts, prompt and file SHA-256 | Reproducibility (guideline Stage 4) |
| Week 9 | Member C | API errors are retried on the next start; an answer still invalid after one retry is kept as "invalid" | Invalid answers are results, not missing data |
| Week 9 | Member C | Pilot runs use a separate log (`--tag pilot`); answers to an older prompt or file version are never reused | Prompts are frozen after the pilot (proposal, Week 10) |
| Week 9 | Member C | Mock provider for offline tests only; its logs are git-ignored | Never mixed with paper numbers |
| Week 9 | Member A | Base `b01` (`insecure_transfer.sol`) dropped: 11 bases, 55 overflow files, 71 files in all | No function credits any balance, so the labelled addition can never wrap and the label "vulnerable" in S1/S3/S5 is not defensible. Found in the pilot: the model flagged S1 but called S3 and S5 unreachable for exactly this reason. Base ids `b02`–`b12` are kept unchanged |
| Week 9 | Member C | Pilot 1 (5 calls, b01, generic prompt) kept in `results/llm/anthropic__claude-sonnet-5-5__pilot.jsonl`; not used for results | Evidence for the b01 decision and the settings below |
| Week 9 | Member C | `max_tokens` 1024 → 2048 | The model reasons in prose before the JSON (up to ~360 output tokens in the pilot); longer files must not be cut off |
| Week 9 | Member C | The parser takes the last JSON object with a `verdict` key; prompts unchanged | Answers put reasoning before the JSON, and the reasoning can contain braces such as `unchecked { ... }` |
| Week 9 | Member B | `meta.write_json` writes LF line endings | On Windows it wrote CRLF, which conflicts with `.gitattributes` (`results/** eol=lf`) and left committed JSON files permanently "modified" |
| Week 10 | Member C | Prompts and LLM settings frozen: `generic` SHA-256 `877fd983…`, `version_aware` SHA-256 `f35fb5d4…`, `claude-sonnet-5-5`, `max_tokens` 2048, temperature not sent, k = 3 | Pilot 2 (12 calls: b12 S1–S5 with both prompts, the r01 pair) gave 12/12 valid answers on the first attempt, none cut off |
| Week 10 | Member C | Second model added before any of its results were seen: `claude-haiku-5-5`, identical design (same 71 files, frozen prompts, `max_tokens` 2048, temperature not sent, k = 3), separate log. No further models will be added. | Sonnet 5.5 answered 378/378 correctly (ceiling effect); a smaller model tests whether the protection-state failure depends on model size |
| Week 11 | Member C | Scoring: positive class per arm; an invalid answer or failed tool run counts as not flagged and is reported as `invalid`; LLM counts pool the 3 runs; exact McNemar tests on per-file majority correctness, reported as exploratory; only untagged, non-mock logs whose prompt and file hashes match the current files are scored | Proposal Section 4; avoids P23's mixed metric bases |
| Week 11 | Member B | Tables 1–2 are generated as LaTeX (booktabs) and Markdown from `results/scores/`; no number is typed by hand | Guideline Stage 4: every number regenerated by a script |
| Week 11 | Member A | Figure 1 is a state × detector grid of flag rates (single-hue blue, value printed in every cell) instead of a line chart | Several detectors have identical results, which would overlap and hide each other as lines; printed values keep the figure readable in greyscale print |
| Week 11 | Member C | Post-hoc sensitivity analysis, added after seeing the Mythril log: a second Mythril row on the reentrancy arm that counts only "State access after external call" (SWC-107). The primary, pre-declared mapping (any SWC-107) is unchanged and reported first | 3 of Mythril's 5 false positives (r01, r04, r05 fixed) come only from the generic warning "External Call To User-Supplied Address", which fires on any call to `msg.sender`; reported as post hoc, not as the main result |
| Week 11 | Member B | Table numbers rounded half up (0.625 → 0.63) | Python's default rounds half to even (0.625 → 0.62 but 0.375 → 0.38), which reads as inconsistent |
| Week 14 | Member C | Clean-clone reproduction passed (2026-11-30): fresh clone → `fetch_data.py` (locked commits), `build_dataset.py --check` (71/71 files match), 117 tests passed, 71/71 compile, `score.py`/`make_tables.py`/`make_figures.py` regenerate every table and figure unchanged | Guideline Stage 4 reproducibility requirement |
| Week 14 | Member C | `scripts/make_facts.py` writes every number quoted in the text (input counts, run dates, retries, tokens, tool versions, Mythril timeouts and issue titles) to `results/tables/facts.md` and `.json` | Appendix A asks that numbers and figures be regenerated by script; no number is typed into the paper by hand |
| Week 14 | Member A | Figure 2: reentrancy verdict per detector and file (share of runs flagged), each fixed file labelled with its protection mechanism; outlined cells are majority verdicts that differ from the ground truth | Shows which fix each tool misreads, which Table 2 cannot; Figure 1 stays as the overflow-by-state view |
| Week 14 | Member B | README lists every third-party tool, data source and model with version and licence, plus the tested platform | Tools and data are used, not redistributed; readers can check each licence and reproduce on their own system |
