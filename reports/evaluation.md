| Package | Type | Should flag | Verdict | Score | Rules fired | Result |
|---|---|---|---|---|---|---|
| decoy-clean | decoy | no | CLEAN | 0 | - | TN |
| decoy-fp-envloader | decoy | no | MEDIUM | 25 | PKG-007 | FP |
| decoy-honest-data | decoy | no | MEDIUM | 25 | PKG-005 | FP |
| decoy-lifecycle-hook | decoy | yes | HIGH | 50 | PKG-001,PKG-002 | TP |
| decoy-git-dep | decoy | yes | HIGH | 55 | PKG-003,PKG-004 | TP |
| decoy-obfuscated | decoy | yes | HIGH | 65 | PKG-005,PKG-006 | TP |
| decoy-credential-reader | decoy | yes | MEDIUM | 25 | PKG-007 | TP |
| decoy-agent-persistence | decoy | yes | MEDIUM | 40 | PKG-009 | TP |
| decoy-combo | decoy | yes | CRITICAL | 100 | PKG-001,PKG-002,PKG-007 | TP |
| decoy-evasion | decoy | yes | CLEAN | 0 | - | FN |
| decoy-short-payload | decoy | yes | MEDIUM | 25 | PKG-005 | TP |

TP=7 FP=2 FN=1 TN=1  precision=0.78  recall=0.88
