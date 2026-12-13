import re
from ..models import Finding, Severity, PackageContext

SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")

# Deny-list: version strings that point somewhere OTHER than the normal npm registry.
NON_REGISTRY = re.compile(
    r"^(github:|gitlab:|bitbucket:|gist:|git\+|git://|git@|https?://|file:|link:"
    r"|[\w.-]+/[\w.-]+(#.*)?$)",
    re.IGNORECASE,
)
PINNED_HASH = re.compile(r"#[0-9a-f]{40}\b", re.IGNORECASE)


def is_non_registry_spec(spec) -> bool:
    return isinstance(spec, str) and bool(NON_REGISTRY.match(spec.strip()))


def run(ctx: PackageContext) -> list:
    findings = []
    manifest = ctx.manifest if isinstance(ctx.manifest, dict) else {}

    for section in SECTIONS:
        deps = manifest.get(section, {})
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            if not is_non_registry_spec(spec):
                continue

            pinned = " pinned to a raw commit hash." if PINNED_HASH.search(spec) else "."
            evidence = f"{section}: {pkg} -> {spec[:100]}"

            findings.append(Finding(
                rule_id="PKG-003",
                title="Dependency from a non-registry source",
                severity=Severity.MEDIUM,
                file="package.json",
                evidence=evidence,
                explanation="This dependency is fetched from a git/URL/file source, "
                            "not the npm registry" + pinned,
                mitre="T1195.002",
            ))
            if section == "optionalDependencies":
                findings.append(Finding(
                    rule_id="PKG-004",
                    title="Non-registry source in optionalDependencies",
                    severity=Severity.HIGH,
                    file="package.json",
                    evidence=evidence,
                    explanation="npm tolerates failures in optionalDependencies, so a "
                                "non-registry source here can hide a payload.",
                    mitre="T1195.002",
                ))
    return findings
