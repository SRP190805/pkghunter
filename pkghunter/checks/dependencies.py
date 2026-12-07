from ..models import Finding, Severity, PackageContext  # noqa: F401


def run(ctx: PackageContext) -> list:
    """TODO (Day 2). Rules: PKG-003, PKG-004.

    Inspect dependencies, devDependencies, optionalDependencies, peerDependencies.
    PKG-003: specifier is NOT a normal semver range (github:, git+https:, git://,
             http(s):// tarball, file:, user/repo shorthand).
    PKG-004: same, but inside optionalDependencies (npm tolerates install failures
             there, which attackers like). Rate it higher.
    Bonus: flag when a git specifier is pinned to a raw 40-hex commit hash.
    """
    return []
