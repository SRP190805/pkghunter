import re
from ..models import Finding, Severity, PackageContext
from .util import iter_texts

SECRET_PATTERNS = [
    (r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----", "private key"),
    (r"\bghp_[A-Za-z0-9]{36}\b", "GitHub personal access token"),
    (r"\bgithub_pat_[A-Za-z0-9_]{22,}\b", "GitHub fine-grained token"),
    (r"\bnpm_[A-Za-z0-9]{36}\b", "npm access token"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key ID"),
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
]


def run(ctx: PackageContext) -> list:
    findings = []
    for rel, text in iter_texts(ctx):
        for pat, label in SECRET_PATTERNS:
            m = re.search(pat, text)
            if m:
                findings.append(Finding(
                    rule_id="PKG-017", title="Embedded secret or private key", severity=Severity.HIGH,
                    file=rel, evidence=f"{label}: {m.group(0)[:6]}... (redacted)",
                    explanation="Secrets published inside a package are exposed to everyone who installs it.",
                    mitre="T1552.001"))
    return findings
