from .models import Severity


def score(findings: list) -> dict:
    """TODO (Day 5): replace this naive version with weighted scoring.

    Ideas: sum weights per rule, add a bonus when a lifecycle hook COMBINES with
    credential access or obfuscation (combos are far more suspicious than singles),
    cap at 100, then map ranges to CLEAN/LOW/MEDIUM/HIGH/CRITICAL.
    """
    top = max((f.severity for f in findings), default=Severity.INFO)
    return {
        "risk_score": int(top) * 25,
        "verdict": top.name if findings else "CLEAN",
        "finding_count": len(findings),
    }
