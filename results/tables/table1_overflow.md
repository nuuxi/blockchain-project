| State | Label | Sonnet 5.5 (generic) | Sonnet 5.5 (version-aware) | Haiku 5.5 (generic) | Haiku 5.5 (version-aware) | Mythril |
|---|---|---|---|---|---|---|
| S1 pre-0.8, unprotected | vulnerable | 33/33 | 33/33 | 33/33 | 33/33 | 11/11 |
| S2 pre-0.8, SafeMath applied | safe | 0/33 | 0/33 | 0/33 | 0/33 | 0/11 |
| S3 pre-0.8, SafeMath present, not applied | vulnerable | 33/33 | 33/33 | 33/33 | 33/33 | 11/11 |
| S4 0.8, checked | safe | 0/33 | 0/33 | 0/33 | 0/33 | 0/11 |
| S5 0.8, `unchecked` | vulnerable | 33/33 | 33/33 | 33/33 | 33/33 | 11/11 |
| Recall (S1, S3, S5) | | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| False-positive rate (S2, S4) | | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Precision | | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| F1 | | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
