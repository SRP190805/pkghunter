import re
from ..models import Finding, Severity, PackageContext

# npm runs these scripts AUTOMATICALLY when someone installs the package.
INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish")

# (regex pattern, plain-English reason)
SUSPICIOUS = [
    (r"\bnode\s+-e\b", "runs inline JavaScript (node -e)"),
    (r"\bbun\b", "launches the Bun runtime"),
    (r"\b(curl|wget)\b", "downloads something from the internet"),
    (r"\|\s*(sh|bash)\b", "pipes data straight into a shell"),
    (r"\bpowershell\b", "launches PowerShell"),
    (r"base64\s+(-d|--decode)", "decodes base64 data"),
]


def run(ctx: PackageContext) -> list:
    findings = []
    manifest = ctx.manifest if isinstance(ctx.manifest, dict) else {}
    scripts = manifest.get("scripts", {})
    if not isinstance(scripts, dict):
        return findings

    for name, cmd in scripts.items():
        if name not in INSTALL_HOOKS or not isinstance(cmd, str):
            continue

        findings.append(Finding(
            rule_id="PKG-001",
            title="Install-time lifecycle hook",
            severity=Severity.LOW,
            file="package.json",
            evidence=f"{name}: {cmd[:120]}",
            explanation=f"'{name}' runs automatically at install, before anyone uses the package.",
            mitre="T1195.002",
        ))

        reasons = [label for pattern, label in SUSPICIOUS
                   if re.search(pattern, cmd, re.IGNORECASE)]
        if reasons:
            findings.append(Finding(
                rule_id="PKG-002",
                title="Hook launches interpreter or downloader",
                severity=Severity.HIGH,
                file="package.json",
                evidence=f"{name}: {cmd[:120]}",
                explanation="The install hook " + "; ".join(reasons) + ".",
                mitre="T1195.002",
            ))
    return findings
