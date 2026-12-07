from ..models import Finding, Severity, PackageContext  # noqa: F401


def run(ctx: PackageContext) -> list:
    """TODO (Day 2). Rules: PKG-001, PKG-002.

    Look in ctx.manifest["scripts"] for install-time hooks:
    preinstall, install, postinstall, prepare, prepublish.
    PKG-001: hook exists.  PKG-002: hook body launches an interpreter/downloader
    (node -e, bun, curl|sh, wget, powershell, base64 -d ...).
    Remember: 'test', 'build', 'lint' are NOT install-time hooks. Avoid false positives.
    """
    return []
