from ..models import Finding, Severity, PackageContext  # noqa: F401


def run(ctx: PackageContext) -> list:
    """TODO (Day 3). Rules: PKG-005, PKG-006.

    PKG-005: long string literals with high Shannon entropy
             H = -sum(p(c) * log2(p(c))) over characters.  English text ~4.0 bits/char,
             random base64 ~5.9. Pick thresholds, then measure false positives.
    PKG-006: dynamic code execution: eval(, new Function(, vm.runIn..., child_process
             exec/spawn fed by decoded data (Buffer.from(..., 'base64'), atob, fromCharCode).
    Start with regex. Stretch goal: use a real JS parser for an AST-based check.
    """
    return []
