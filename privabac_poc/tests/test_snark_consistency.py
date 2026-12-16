import json
from pathlib import Path

from privabac_poc.snark_profile import check_snark_profile_fixture


def test_python_sha_profile_matches_fixture_expectations():
    paths = sorted(Path("fixtures/snark").glob("*.json"))
    assert len(paths) == 11
    for path in paths:
        document = json.loads(path.read_text(encoding="utf-8"))
        assert "python_relation" in document, path
        assert check_snark_profile_fixture(document) is document["semantic"][
            "expected_valid"
        ], path
