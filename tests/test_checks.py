"""Written FIRST (TDD). These FAIL until you implement the checks. That's intentional."""
from pathlib import Path
import pytest
from pkghunter.cli import load_context, run_checks

DECOYS = Path(__file__).resolve().parent.parent / "decoys"

EXPECTED = {
    "decoy-lifecycle-hook": {"PKG-001"},
    "decoy-git-dep": {"PKG-003", "PKG-004"},
    "decoy-obfuscated": {"PKG-005", "PKG-006"},
    "decoy-credential-reader": {"PKG-007"},
    "decoy-agent-persistence": {"PKG-009"},
}


def found_rules(name: str) -> set:
    return {f.rule_id for f in run_checks(load_context(DECOYS / name))}


@pytest.mark.parametrize("name,expected", EXPECTED.items())
def test_decoy_is_detected(name, expected):
    assert expected <= found_rules(name)


def test_clean_package_has_no_findings():
    assert found_rules("decoy-clean") == set()
