import pytest
from pkghunter.cli import load_context, run_checks
from pkghunter.archive import inspect_archive
from pkghunter.testdata import build_binary_decoys

EXPECTED = {
    "decoy-disguised": {"PKG-011", "PKG-012"},
    "decoy-appended": {"PKG-014"},
    "decoy-wav": {"PKG-014"},
    "decoy-native": {"PKG-012"},
    "decoy-packed": {"PKG-015"},
    "decoy-hidden": {"PKG-016"},
    "decoy-typosquat": {"PKG-018"},
    "decoy-badjson": {"PKG-018"},
    "decoy-badscripts": {"PKG-018"},
    "decoy-secret": {"PKG-017"},
}


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory):
    return build_binary_decoys(tmp_path_factory.mktemp("bin"))


@pytest.mark.parametrize("name,expected", EXPECTED.items())
def test_binary_decoy_detected(fixtures, name, expected):
    found = {f.rule_id for f in run_checks(load_context(fixtures / name))}
    assert expected <= found


def test_evil_archive_flagged(fixtures):
    findings, root, tmp = inspect_archive(fixtures / "archives" / "evil-structure.tgz")
    assert {f.rule_id for f in findings} == {"PKG-019"}
    assert len(findings) >= 4
    assert root is None          # refused to extract because of path traversal


def test_clean_archive_is_clean(fixtures):
    findings, root, tmp = inspect_archive(fixtures / "archives" / "clean.tgz")
    assert findings == [] and root is not None
    import shutil; shutil.rmtree(tmp, ignore_errors=True)
