| Test | Arm | First | Second | Pairs | Only first correct | Only second correct | Exact McNemar p |
|---|---|---|---|---|---|---|---|
| state | overflow | Sonnet 5.5 (generic): S1 | Sonnet 5.5 (generic): S4 | 11 | 0 | 0 | 1.000 |
| state | overflow | Sonnet 5.5 (generic): S4 | Sonnet 5.5 (generic): S5 | 11 | 0 | 0 | 1.000 |
| state | overflow | Sonnet 5.5 (generic): S1 | Sonnet 5.5 (generic): S2 | 11 | 0 | 0 | 1.000 |
| state | overflow | Sonnet 5.5 (generic): S2 | Sonnet 5.5 (generic): S3 | 11 | 0 | 0 | 1.000 |
| state | overflow | Sonnet 5.5 (version-aware): S1 | Sonnet 5.5 (version-aware): S4 | 11 | 0 | 0 | 1.000 |
| state | overflow | Sonnet 5.5 (version-aware): S4 | Sonnet 5.5 (version-aware): S5 | 11 | 0 | 0 | 1.000 |
| state | overflow | Sonnet 5.5 (version-aware): S1 | Sonnet 5.5 (version-aware): S2 | 11 | 0 | 0 | 1.000 |
| state | overflow | Sonnet 5.5 (version-aware): S2 | Sonnet 5.5 (version-aware): S3 | 11 | 0 | 0 | 1.000 |
| state | overflow | Haiku 5.5 (generic): S1 | Haiku 5.5 (generic): S4 | 11 | 0 | 0 | 1.000 |
| state | overflow | Haiku 5.5 (generic): S4 | Haiku 5.5 (generic): S5 | 11 | 0 | 0 | 1.000 |
| state | overflow | Haiku 5.5 (generic): S1 | Haiku 5.5 (generic): S2 | 11 | 0 | 0 | 1.000 |
| state | overflow | Haiku 5.5 (generic): S2 | Haiku 5.5 (generic): S3 | 11 | 0 | 0 | 1.000 |
| state | overflow | Haiku 5.5 (version-aware): S1 | Haiku 5.5 (version-aware): S4 | 11 | 0 | 0 | 1.000 |
| state | overflow | Haiku 5.5 (version-aware): S4 | Haiku 5.5 (version-aware): S5 | 11 | 0 | 0 | 1.000 |
| state | overflow | Haiku 5.5 (version-aware): S1 | Haiku 5.5 (version-aware): S2 | 11 | 0 | 0 | 1.000 |
| state | overflow | Haiku 5.5 (version-aware): S2 | Haiku 5.5 (version-aware): S3 | 11 | 0 | 0 | 1.000 |
| state | overflow | Mythril: S1 | Mythril: S4 | 11 | 0 | 0 | 1.000 |
| state | overflow | Mythril: S4 | Mythril: S5 | 11 | 0 | 0 | 1.000 |
| state | overflow | Mythril: S1 | Mythril: S2 | 11 | 0 | 0 | 1.000 |
| state | overflow | Mythril: S2 | Mythril: S3 | 11 | 0 | 0 | 1.000 |
| prompt | overflow | Haiku 5.5 (generic) | Haiku 5.5 (version-aware) | 55 | 0 | 0 | 1.000 |
| prompt | overflow | Sonnet 5.5 (generic) | Sonnet 5.5 (version-aware) | 55 | 0 | 0 | 1.000 |
| detector | overflow | Sonnet 5.5 (generic) | Haiku 5.5 (generic) | 55 | 0 | 0 | 1.000 |
| detector | overflow | Sonnet 5.5 (generic) | Mythril | 55 | 0 | 0 | 1.000 |
| detector | overflow | Haiku 5.5 (generic) | Mythril | 55 | 0 | 0 | 1.000 |
| detector | reentrancy | Sonnet 5.5 (generic) | Haiku 5.5 (generic) | 16 | 0 | 0 | 1.000 |
| detector | reentrancy | Sonnet 5.5 (generic) | Slither | 16 | 3 | 0 | 0.250 |
| detector | reentrancy | Sonnet 5.5 (generic) | Mythril | 16 | 5 | 0 | 0.063 |
| detector | reentrancy | Sonnet 5.5 (generic) | Mythril, state access only | 16 | 2 | 0 | 0.500 |
| detector | reentrancy | Haiku 5.5 (generic) | Slither | 16 | 3 | 0 | 0.250 |
| detector | reentrancy | Haiku 5.5 (generic) | Mythril | 16 | 5 | 0 | 0.063 |
| detector | reentrancy | Haiku 5.5 (generic) | Mythril, state access only | 16 | 2 | 0 | 0.500 |
| detector | reentrancy | Slither | Mythril | 16 | 3 | 1 | 0.625 |
| detector | reentrancy | Slither | Mythril, state access only | 16 | 0 | 1 | 1.000 |
| detector | reentrancy | Mythril | Mythril, state access only | 16 | 0 | 3 | 0.250 |
