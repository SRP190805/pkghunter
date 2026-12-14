| Package | Type | Should flag | Verdict | Score | Rules fired | Result |
|---|---|---|---|---|---|---|
| decoy-clean | decoy | no | CLEAN | 0 | - | TN |
| decoy-fp-envloader | decoy | no | MEDIUM | 25 | PKG-007 | FP |
| decoy-honest-data | decoy | no | MEDIUM | 25 | PKG-005 | FP |
| decoy-lifecycle-hook | decoy | yes | CRITICAL | 75 | PKG-001,PKG-002,PKG-018 | TP |
| decoy-git-dep | decoy | yes | HIGH | 55 | PKG-003,PKG-004 | TP |
| decoy-obfuscated | decoy | yes | HIGH | 65 | PKG-005,PKG-006 | TP |
| decoy-credential-reader | decoy | yes | MEDIUM | 25 | PKG-007 | TP |
| decoy-agent-persistence | decoy | yes | MEDIUM | 40 | PKG-009 | TP |
| decoy-combo | decoy | yes | CRITICAL | 100 | PKG-001,PKG-002,PKG-007,PKG-018 | TP |
| decoy-evasion | decoy | yes | CLEAN | 0 | - | FN |
| decoy-short-payload | decoy | yes | MEDIUM | 25 | PKG-005 | TP |
| express | real | no | CLEAN | 0 | - | TN |
| lodash | real | no | CLEAN | 0 | - | TN |
| chalk | real | no | CLEAN | 0 | - | TN |
| axios | real | no | LOW | 10 | PKG-001 | TN |
| left-pad | real | no | CLEAN | 0 | - | TN |
| commander | real | no | CLEAN | 0 | - | TN |
| debug | real | no | MEDIUM | 25 | PKG-007 | FP |
| uuid | real | no | LOW | 10 | PKG-001 | TN |

TP=7 FP=3 FN=1 TN=8  precision=0.70  recall=0.88
