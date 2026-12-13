import re
from ..models import Finding, Severity, PackageContext
from .util import iter_texts

CRED_PATTERNS = [
    (r"\.npmrc", "npm auth file"),
    (r"\.aws\b", "AWS credentials folder"),
    (r"\.ssh\b", "SSH keys folder"),
    (r"\.git-credentials", "saved git passwords"),
    (r"""['"/]\.env['"]""", ".env secrets file"),
    (r"\b(NPM_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY)\b", "secret token variable"),
    (r"(Object\.(keys|entries|values)|JSON\.stringify)\(\s*process\.env\s*\)", "dumps all env variables"),
]
NETWORK = re.compile(
    r"https?\.request|\bfetch\s*\(|XMLHttpRequest|webhook\.site|discord(app)?\.com/api/webhooks"
    r"|pastebin|requestbin|ngrok", re.IGNORECASE)

PERSIST_PATTERNS = [
    (r"\.claude\b", "Claude agent config"),
    (r"\.cursor\b", "Cursor config"),
    (r"\.vscode/(tasks|settings|launch)", "VS Code config"),
    (r"\.(bashrc|zshrc|profile|bash_profile)\b", "shell startup file"),
    (r"\.git/hooks", "git hooks"),
]
WRITES = re.compile(r"writeFile|appendFile|createWriteStream|>>|\btee\b")


def _hits(patterns, text):
    return [label for pat, label in patterns if re.search(pat, text, re.IGNORECASE)]


def run(ctx: PackageContext) -> list:
    findings = []
    for rel, text in iter_texts(ctx):

        creds = _hits(CRED_PATTERNS, text)
        if creds:
            has_net = bool(NETWORK.search(text))
            findings.append(Finding(
                rule_id="PKG-007",
                title="Credential-store access" + (" plus network I/O" if has_net else ""),
                severity=Severity.HIGH if has_net else Severity.MEDIUM,
                file=rel,
                evidence="; ".join(creds),
                explanation="This file references secrets stores"
                            + (" and also talks to the network, a theft-and-send pattern."
                               if has_net else "."),
                mitre="T1552.001",
            ))

        persist = _hits(PERSIST_PATTERNS, text)
        if persist:
            writes = bool(WRITES.search(text))
            findings.append(Finding(
                rule_id="PKG-009",
                title="Agent/IDE/shell config modification",
                severity=Severity.HIGH if writes else Severity.MEDIUM,
                file=rel,
                evidence="; ".join(persist),
                explanation="Touching these files can give malware persistence"
                            + (" and this file writes to disk." if writes else "."),
                mitre="T1546",
            ))
    return findings
