import pytest
from pkghunter.checks.dependencies import is_non_registry_spec

@pytest.mark.parametrize("spec,expected", [
    ("^1.3.0", False), ("~2.0.1", False), ("1.2.3", False), ("*", False),
    ("latest", False), (">=1.0.0 <2.0.0", False), ("1.x", False),
    ("^1 || ^2", False), ("1.0.0-beta.1", False),
    ("npm:other@^1.0.0", False), ("workspace:*", False),
    ("github:user/repo#abc123", True), ("git+https://github.com/u/r.git", True),
    ("https://example.com/pkg.tgz", True), ("file:../local", True),
    ("user/repo", True), ("user/repo#" + "a" * 40, True),
])
def test_spec(spec, expected):
    assert is_non_registry_spec(spec) is expected
