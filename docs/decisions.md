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
