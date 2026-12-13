from .models import Severity

BASE = {
    "PKG-001": 10, "PKG-002": 40, "PKG-003": 20, "PKG-004": 35,
    "PKG-005": 25, "PKG-006": 30, "PKG-007": 25, "PKG-009": 30,
}
HIGH_BONUS = 10
HIGH_BONUS_RULES = {"PKG-006", "PKG-007", "PKG-009"}
HOOK_RULES = {"PKG-001", "PKG-002"}
PAYLOAD_RULES = {"PKG-005", "PKG-006", "PKG-007", "PKG-009"}


def verdict_for(points: int) -> str:
    if points <= 0:
        return "CLEAN"
    if points < 25:
        return "LOW"
    if points < 50:
        return "MEDIUM"
    if points < 75:
        return "HIGH"
    return "CRITICAL"


def score(findings: list) -> dict:
    """0-100 risk score. Each DISTINCT rule counts once; combos add a bonus."""
    rules = {}
    for f in findings:
        pts = BASE.get(f.rule_id, 5)
        if f.rule_id in HIGH_BONUS_RULES and f.severity >= Severity.HIGH:
            pts += HIGH_BONUS
        rules[f.rule_id] = max(rules.get(f.rule_id, 0), pts)

    points = sum(rules.values())
    found = set(rules)
    combos = []
    if found & HOOK_RULES and found & PAYLOAD_RULES:
        points += 20
        combos.append("install hook + suspicious payload behaviour (+20)")
    if "PKG-006" in found and found & {"PKG-007", "PKG-009"}:
        points += 10
        combos.append("dynamic execution + credential/config access (+10)")

    points = min(points, 100)
    return {"risk_score": points, "verdict": verdict_for(points),
            "finding_count": len(findings), "combos": combos}
