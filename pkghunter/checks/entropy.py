import math
import re
from collections import Counter
from ..models import Finding, Severity, PackageContext
from .util import iter_texts

CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".sh", ".py"}
MIN_LEN = 200            # ignore short strings: they can't reach high entropy
THRESHOLD = 5.0          # bits per character (English ~4.0, random base64 ~5.9)

BLOB = re.compile(r"[A-Za-z0-9+/=_-]{%d,}" % MIN_LEN)
DYNAMIC_EXEC = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.run\w*\s*\(")
DECODER = re.compile(r"Buffer\.from\([^)]*base64|\batob\s*\(|fromCharCode")


def shannon_entropy(s: str) -> float:
    """H = -sum(p * log2(p)) over each distinct character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def run(ctx: PackageContext) -> list:
    findings = []
    for rel, text in iter_texts(ctx, CODE_EXT):

        for m in BLOB.finditer(text):
            blob = m.group(0)
            h = shannon_entropy(blob)
            if h >= THRESHOLD:
                findings.append(Finding(
                    rule_id="PKG-005",
                    title="High-entropy string (possible packed payload)",
                    severity=Severity.MEDIUM,
                    file=rel,
                    evidence=f"{len(blob)} chars, entropy {h:.2f}: {blob[:30]}...",
                    explanation="A long string this random usually means encoded, "
                                "compressed or encrypted data.",
                    mitre="T1027",
                ))

        if DYNAMIC_EXEC.search(text):
            decoded = bool(DECODER.search(text))
            findings.append(Finding(
                rule_id="PKG-006",
                title="Dynamic code execution" + (" on decoded data" if decoded else ""),
                severity=Severity.HIGH if decoded else Severity.MEDIUM,
                file=rel,
                evidence=DYNAMIC_EXEC.search(text).group(0),
                explanation=("eval/Function combined with a base64 decoder hides what actually runs."
                             if decoded else "eval/Function can run arbitrary text as code."),
                mitre="T1027",
            ))
    return findings
