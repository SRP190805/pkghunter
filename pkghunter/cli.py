"""pkghunter CLI. Static analysis ONLY: package code is never executed.
Accepts an unpacked folder OR a .tgz archive."""
import argparse
import json
import shutil
import sys
from pathlib import Path

from .models import PackageContext
from .checks import CHECKS
from .scoring import score
from .report import write_markdown
from .archive import inspect_archive

TEXT_EXT = {".js", ".mjs", ".cjs", ".json", ".sh", ".ts", ".py"}
MAX_BYTES = 2_000_000


def load_context(root: Path) -> PackageContext:
    root = Path(root).resolve()
    manifest_path = root / "package.json"
    manifest, err = {}, ""
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(manifest, dict):
                manifest, err = {}, "package.json is not a JSON object"
        except ValueError as e:
            manifest, err = {}, f"package.json is not valid JSON: {e}"[:120]
    files = [
        p for p in root.rglob("*")
        if p.is_file()
        and not p.is_symlink()
        and p.suffix in TEXT_EXT
        and p.stat().st_size <= MAX_BYTES
        and "node_modules" not in p.parts
    ]
    return PackageContext(root=root, manifest=manifest, files=files, manifest_error=err)


def run_checks(ctx: PackageContext) -> list:
    findings = []
    for check in CHECKS:
        findings.extend(check(ctx))
    return findings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pkghunter", description=__doc__)
    ap.add_argument("path", type=Path, help="unpacked package folder or .tgz archive")
    ap.add_argument("--json", type=Path, help="write JSON report to this path")
    ap.add_argument("--md", type=Path, help="write a Markdown report to this path")
    args = ap.parse_args(argv)

    arch_findings, tmp, root = [], None, args.path
    if args.path.is_file():
        arch_findings, root, tmp = inspect_archive(args.path)
    try:
        if root is not None:
            ctx = load_context(root)
            findings = arch_findings + run_checks(ctx)
        else:
            ctx = PackageContext(root=args.path, manifest={}, files=[])
            findings = arch_findings
        result = score(findings)
        name = ctx.manifest.get("name", args.path.name)

        print(f"Package : {name}")
        print(f"Verdict : {result['verdict']}  (risk {result['risk_score']}/100, {result['finding_count']} findings)")
        for f in sorted(findings, key=lambda x: -x.severity):
            print(f"  [{f.severity.name:8}] {f.rule_id} {f.title}  ({f.file})")

        if args.json:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(
                {"package": name, "result": result,
                 "findings": [f.to_dict() for f in findings]}, indent=2))
        if args.md:
            args.md.parent.mkdir(parents=True, exist_ok=True)
            write_markdown(args.md, name, result, findings)
        return 2 if result["verdict"] in ("HIGH", "CRITICAL") else 0
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
