import json
import pytest

from security_scanner.checks.disclosure_evidence import (
    DisclosureEvidence,
    is_source_map_json,
)
from security_scanner.checks.disclosure_checks import DisclosureEvaluator
from security_scanner.checks.evidence import EvidenceCollection
from security_scanner.checks.registry import CHECK_DEFINITIONS


@pytest.mark.parametrize("value", [True, False, 1.0, 13.0, -1, 14])
def test_request_count_requires_bounded_integer(value):
    with pytest.raises(ValueError):
        DisclosureEvidence(request_count=value)


@pytest.mark.parametrize("kwargs", [
    {"sensitive_results": ((404, "not_found", None),) * 7},
    {"directory_results": ((404, "not_found"),) * 3},
    {"public_file_results": ((404, "security", "not_found", "unknown"),) * 3},
    {"public_file_results": ((404, "robots", "not_found", "unknown"),) * 2},
    {"error_patterns": ("sql_error",) * 5},
])
def test_observation_count_cannot_exceed_scope(kwargs):
    with pytest.raises(ValueError):
        DisclosureEvidence(**kwargs)


def test_disclosure_sequences_are_immutable():
    original = [(404, "not_found")]
    data = DisclosureEvidence(directory_results=original)
    original.clear()
    assert data.directory_results == ((404, "not_found"),)


@pytest.mark.parametrize("version,expected", [
    (3, True), (3.0, False), ("3", False),
    (True, False), (None, False),
])
def test_source_map_version_requires_integer(version, expected):
    sample = json.dumps({
        "version": version,
        "sources": ["fixture.js"],
        "mappings": "AAAA",
    }).encode()
    assert is_source_map_json(sample) is expected


@pytest.mark.parametrize("observation", [
    (206, "security", "present", "text/plain"),
    (404, "security", "present", "text/plain"),
    (500, "security", "present", "text/plain"),
    (200, "security", "present", "text/html"),
    (200, "security", "not_found", "text/plain"),
    (None, "security", "present", "text/plain"),
])
def test_contradictory_public_file_evidence_is_inconclusive(observation):
    definition = next(
        item for item in CHECK_DEFINITIONS
        if item.check_id == "public_security_files"
    )
    data = DisclosureEvidence(public_file_results=(
        observation,
        (404, "security", "not_found", "unknown"),
        (404, "robots", "not_found", "unknown"),
    ))
    result = DisclosureEvaluator(definition).evaluate(
        EvidenceCollection(http_status=200, disclosure_evidence=data)
    )
    assert result.status == "not_verified"
