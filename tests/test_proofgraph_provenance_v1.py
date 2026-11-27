import json
from hashlib import sha256

import pytest

from security_scanner.checks.proofgraph_v2 import (
    build_proofgraph_v2,
)
from security_scanner.checks.proofgraph_provenance import (
    MAX_SOURCE_BYTES,
    create_provenance_manifest,
    verify_provenance_manifest,
)


def reflection():
    return {
        "target_origin": "https://example.test",
        "path": "/catalog",
        "parameter": "searchTerm",
        "http_status": 200,
        "reflection_state": "reflected",
        "contexts": ["script_code"],
        "xss_confirmed": False,
        "checked_at_utc": "2026-11-27T12:31:26+00:00",
    }


def encoding():
    return {
        "target_origin": "https://example.test",
        "path": "/catalog",
        "parameter": "searchTerm",
        "http_status": 200,
        "request_error": None,
        "sample_complete": True,
        "checked_at_utc": "2026-11-27T13:20:54+00:00",
        "encoding_evidence": {
            "schema_version": "1.0",
            "state": "observed",
            "script_occurrences": 6,
            "encoding_categories": {
                "backslash_escaped": 1,
                "javascript_unicode": 0,
                "url_encoded": 5,
                "html_entity": 0,
                "raw_apostrophe": 0,
                "other": 0,
            },
            "xss_verification": "not_verified",
            "vulnerability_confirmed": False,
        },
    }


def serialize(value):
    return json.dumps(
        value, indent=2, sort_keys=True
    ).encode("utf-8")


def records(r=None, e=None):
    r = reflection() if r is None else r
    e = encoding() if e is None else e
    report = build_proofgraph_v2(
        r, e, candidate_source="get_form"
    )
    return serialize(r), serialize(e), serialize(report)


def manifest_for(raw=None):
    r, e, p = records() if raw is None else raw
    return create_provenance_manifest(
        r, e, p, candidate_source="get_form"
    )


def test_manifest_verifies_against_original_records():
    raw = records()
    manifest = manifest_for(raw)

    assert verify_provenance_manifest(
        manifest, *raw, candidate_source="get_form"
    )


def test_hashes_match_exact_source_bytes():
    raw = records()
    manifest = manifest_for(raw)

    assert manifest["sources"]["reflection"]["sha256"] == (
        sha256(raw[0]).hexdigest()
    )
    assert manifest["sources"]["encoding"]["sha256"] == (
        sha256(raw[1]).hexdigest()
    )
    assert manifest["report_sha256"] == (
        sha256(raw[2]).hexdigest()
    )


def test_scope_and_timeline_are_present():
    manifest = manifest_for()

    assert manifest["scope"]["path"] == "/catalog"
    assert manifest["scope"]["parameter"] == "searchTerm"
    assert manifest["timeline"]["gap_seconds"] == 2968.0
    assert manifest["timeline"]["same_http_response"] is False


def test_raw_values_are_not_copied():
    r = reflection()
    e = encoding()
    r["private_body"] = "SECRET_BODY_123"
    e["raw_marker"] = "SECRET_MARKER_456"

    raw = records(r, e)
    text = json.dumps(manifest_for(raw))

    assert "SECRET_BODY_123" not in text
    assert "SECRET_MARKER_456" not in text


def test_changed_source_bytes_are_detected():
    raw = records()
    manifest = manifest_for(raw)

    with pytest.raises(ValueError):
        verify_provenance_manifest(
            manifest,
            raw[0] + b" ",
            raw[1],
            raw[2],
            candidate_source="get_form",
        )


def test_changed_report_is_detected():
    raw = records()
    manifest = manifest_for(raw)
    altered = json.loads(raw[2])
    altered["summary"] = "MODIFIED"

    with pytest.raises(ValueError):
        verify_provenance_manifest(
            manifest,
            raw[0],
            raw[1],
            serialize(altered),
            candidate_source="get_form",
        )


def test_changed_manifest_is_detected():
    raw = records()
    manifest = manifest_for(raw)
    manifest["verification"]["report_reproduced"] = False

    with pytest.raises(ValueError):
        verify_provenance_manifest(
            manifest, *raw, candidate_source="get_form"
        )


def test_different_source_scope_is_rejected():
    e = encoding()
    e["parameter"] = "differentParameter"

    with pytest.raises(ValueError):
        manifest_for(records(reflection(), e))


def test_missing_timestamp_is_rejected():
    r = reflection()
    del r["checked_at_utc"]

    with pytest.raises(ValueError):
        manifest_for(records(r, encoding()))


def test_naive_timestamp_is_rejected():
    r = reflection()
    r["checked_at_utc"] = "2026-11-27T12:31:26"

    with pytest.raises(ValueError):
        manifest_for(records(r, encoding()))


def test_invalid_origin_is_rejected():
    e = encoding()
    e["target_origin"] = "http://example.test"

    with pytest.raises(ValueError):
        manifest_for(records(reflection(), e))


def test_duplicate_json_keys_are_rejected():
    raw = records()
    duplicated = (
        b'{"duplicate":1,"duplicate":2,'
        + raw[0][1:]
    )

    with pytest.raises(ValueError):
        manifest_for((duplicated, raw[1], raw[2]))


def test_oversized_source_is_rejected():
    raw = records()

    with pytest.raises(ValueError):
        manifest_for((
            b"X" * (MAX_SOURCE_BYTES + 1),
            raw[1],
            raw[2],
        ))


def test_candidate_source_change_is_rejected():
    raw = records()
    manifest = manifest_for(raw)

    with pytest.raises(ValueError):
        verify_provenance_manifest(
            manifest, *raw, candidate_source="link"
        )


def test_manifest_does_not_claim_authenticity():
    manifest = manifest_for()
    verification = manifest["verification"]

    assert verification["source_authenticity_verified"] is False
    assert verification["xss_exploitability_verified"] is False
    assert manifest["candidate_discovery"][
        "independently_verified"
    ] is False
