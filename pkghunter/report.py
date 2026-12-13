from datetime import date
from . import __version__

ACTION = {
    "CLEAN": "No static signals found. Install normally (still prefer --ignore-scripts).",
    "LOW": "Minor signals. Install with --ignore-scripts and skim the flagged files.",
    "MEDIUM": "Review manually before installing. Use --ignore-scripts.",
    "HIGH": "Do not install. Isolate the package and review or report it.",
    "CRITICAL": "Do not install. If already installed, treat the machine as compromised and rotate secrets.",
}


def write_markdown(path, name, result, findings):
    lines = [
        f"# pkghunter report: {name}", "",
        f"- Scan date: {date.today().isoformat()}",
        f"- Scanner version: {__version__}",
        f"- **Verdict: {result['verdict']}** (risk score {result['risk_score']}/100)",
        f"- Recommended action: {ACTION[result['verdict']]}", "",
    ]
    if result.get("combos"):
        lines += ["Escalation combos: " + "; ".join(result["combos"]), ""]
    lines += ["## Findings", "", "| ID | Severity | Title | File | Evidence |", "|---|---|---|---|---|"]
    for f in sorted(findings, key=lambda x: -x.severity):
        ev = f.evidence.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {f.rule_id} | {f.severity.name} | {f.title} | `{f.file}` | `{ev}` |")
    if not findings:
        lines.append("| - | - | No findings | - | - |")
    lines += ["", "## Why each finding matters", ""]
    for f in findings:
        lines.append(f"- **{f.rule_id}** ({f.file}): {f.explanation} {('ATT&CK ' + f.mitre) if f.mitre else ''}")
    lines += ["", "_Static analysis only. Package code was never executed._", ""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
