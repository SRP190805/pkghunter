from ..models import Finding, Severity, PackageContext  # noqa: F401


def run(ctx: PackageContext) -> list:
    """TODO (Day 3-4). Rules: PKG-007, PKG-008(stretch), PKG-009, PKG-010(stretch).

    PKG-007: references to credential stores: .npmrc, .aws/credentials, .ssh/, .env,
             .git-credentials, NPM_TOKEN, GITHUB_TOKEN, process.env enumeration.
    PKG-009: writes/references to agent or IDE config: .claude/settings.json,
             .vscode/tasks.json, .cursor/, shell rc files (.bashrc, .zshrc).
    Severity idea: file-read alone = MEDIUM; read + network call in same file = HIGH.
    """
    return []
