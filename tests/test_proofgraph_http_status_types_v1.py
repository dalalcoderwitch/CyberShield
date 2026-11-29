"""Strict HTTP status type regression tests for ProofGraph v2."""

import copy

import pytest

from security_scanner.checks.proofgraph_v2 import (
    build_proofgraph_v2,
)


def evidence_records():
    reflection = {
        "target_origin": "https://example.test",
        "path": "/catalog",
        "parameter": "searchTerm",
        "http_status": 200,
        "reflection_state": "reflected",
        "contexts": ["script_code"],
        "xss_confirmed": False,
        "checked_at_utc": "2026-11-27T12:00:00+00:00",
    }

    encoding = {
        "target_origin": "https://example.test",
        "path": "/catalog",
        "parameter": "searchTerm",
        "http_status": 200,
        "request_error": None,
        "sample_complete": True,
        "checked_at_utc": "2026-11-27T12:01:00+00:00",
        "encoding_evidence": {
            "schema_version": "1.0",
            "state": "observed",
            "script_occurrences": 1,
            "encoding_categories": {
                "backslash_escaped": 1,
                "javascript_unicode": 0,
                "url_encoded": 0,
                "html_entity": 0,
                "raw_apostrophe": 0,
                "other": 0,
            },
            "xss_verification": "not_verified",
            "vulnerability_confirmed": False,
        },
    }

    return reflection, encoding


def build(reflection, encoding):
    return build_proofgraph_v2(
        reflection,
        encoding,
        candidate_source="get_form",
    )


def test_valid_integer_http_status_is_accepted():
    reflection, encoding = evidence_records()

    report = build(reflection, encoding)

    assert report["vulnerability_confirmed"] is False
    assert report["xss_verification"] == "not_verified"


@pytest.mark.parametrize("source", ["reflection", "encoding"])
def test_float_http_status_is_rejected(source):
    reflection, encoding = evidence_records()

    if source == "reflection":
        reflection["http_status"] = 200.0
    else:
        encoding["http_status"] = 200.0

    with pytest.raises(ValueError):
        build(reflection, encoding)
