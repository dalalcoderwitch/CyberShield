"""Adversarial JSON type-integrity tests for ProofGraph.

These tests deliberately challenge report reproducibility.
No networking, backend changes or exploit requests.
"""

import json

import pytest

from security_scanner.checks.proofgraph_v2 import (
    build_proofgraph_v2,
)
from security_scanner.checks.proofgraph_provenance import (
    create_provenance_manifest,
    verify_provenance_manifest,
)


def as_bytes(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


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

    report = build_proofgraph_v2(
        reflection,
        encoding,
        candidate_source="get_form",
    )

    return (
        as_bytes(reflection),
        as_bytes(encoding),
        report,
    )


def test_rejects_false_replaced_by_integer_zero():
    reflection, encoding, report = evidence_records()

    # The security conclusion must remain a JSON boolean.
    report["vulnerability_confirmed"] = 0

    with pytest.raises(ValueError):
        create_provenance_manifest(
            reflection,
            encoding,
            as_bytes(report),
            candidate_source="get_form",
        )


def test_rejects_true_replaced_by_integer_one():
    reflection, encoding, report = evidence_records()

    report_bytes = as_bytes(report)

    manifest = create_provenance_manifest(
        reflection,
        encoding,
        report_bytes,
        candidate_source="get_form",
    )

    # Try replacing a verification boolean with an integer.
    manifest["verification"]["report_reproduced"] = 1

    with pytest.raises(ValueError):
        verify_provenance_manifest(
            manifest,
            reflection,
            encoding,
            report_bytes,
            candidate_source="get_form",
        )


def test_valid_original_evidence_still_passes():
    reflection, encoding, report = evidence_records()

    report_bytes = as_bytes(report)

    manifest = create_provenance_manifest(
        reflection,
        encoding,
        report_bytes,
        candidate_source="get_form",
    )

    assert verify_provenance_manifest(
        manifest,
        reflection,
        encoding,
        report_bytes,
        candidate_source="get_form",
    ) is True
