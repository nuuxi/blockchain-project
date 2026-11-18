| Detector | TP | FP | TN | FN | Precision | Recall | F1 | FPR (fixed) |
|---|---|---|---|---|---|---|---|---|
| Sonnet 5.5 | 24 | 0 | 24 | 0 | 1.00 | 1.00 | 1.00 | 0.00 |
| Haiku 5.5 | 24 | 0 | 24 | 0 | 1.00 | 1.00 | 1.00 | 0.00 |
| Slither | 8 | 3 | 5 | 0 | 0.73 | 1.00 | 0.84 | 0.38 |
| Mythril | 8 | 5 | 3 | 0 | 0.62 | 1.00 | 0.76 | 0.63 |
| Mythril, state access only | 8 | 2 | 6 | 0 | 0.80 | 1.00 | 0.89 | 0.25 |

"Mythril, state access only" is a post-hoc sensitivity analysis that counts only Mythril's "State access after external call" issues, not its generic "External Call To User-Supplied Address" warning (both SWC-107).
