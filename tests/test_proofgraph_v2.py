from copy import deepcopy
import json

import pytest

from security_scanner.checks.proofgraph_v2 import (
    build_proofgraph_v2,
)


def reflection():
    return {
        "target_origin": "https://example.test",
        "path": "/catalog",
        "parameter": "searchTerm",
        "http_status": 200,
        "checked_at_utc": "2026-11-27T12:00:00+00:00",
        "reflection_state": "reflected",
        "contexts": ["script_code"],
        "xss_confirmed": False,
    }


def encoding():
    return {
        "target_origin": "https://example.test",
        "path": "/catalog",
        "parameter": "searchTerm",
        "http_status": 200,
        "checked_at_utc": "2026-11-27T12:01:00+00:00",
        "request_error": None,
        "sample_complete": True,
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


def build(r=None, e=None):
    return build_proofgraph_v2(
        reflection() if r is None else r,
        encoding() if e is None else e,
        candidate_source="get_form",
    )


def node_map(report):
    return {
        item["id"]: item
        for item in report["proof_graph"]["nodes"]
    }


def test_six_stage_graph():
    data = build()

    assert len(data["proof_graph"]["nodes"]) == 6
    assert len(data["proof_graph"]["links"]) == 5
    assert data["schema_version"] == "2.0"


def test_encoding_evidence_is_recorded():
    data = build()
    node = node_map(data)["encoding_behavior"]

    assert node["state"] == "observed"
    assert node["script_occurrences"] == 6
    assert node["encoding_categories"]["backslash_escaped"] == 1
    assert node["encoding_categories"]["url_encoded"] == 5


def test_encoding_security_remains_unverified():
    data = build()
    nodes = node_map(data)

    assert nodes["encoding_review"]["state"] == "not_verified"
    assert nodes["execution_verification"]["state"] == "not_verified"
    assert data["xss_verification"] == "not_verified"
    assert data["vulnerability_confirmed"] is False


def test_graph_and_plan_counts_match():
    data = build()
    plan = data["evidence_plan"]

    assert plan["resolved_nodes"] == 4
    assert plan["total_nodes"] == 6
    assert plan["missing_evidence"] == [
        "encoding_review",
        "execution_verification",
    ]


def test_separate_request_provenance_is_explicit():
    provenance = build()["evidence_provenance"]

    assert provenance["source_count"] == 2
    assert provenance["same_http_response"] is False
    assert provenance["candidate_source_basis"] == (
        "caller_supplied_prior_discovery"
    )


def test_mismatched_parameter_is_rejected():
    item = encoding()
    item["parameter"] = "productId"

    with pytest.raises(ValueError):
        build(e=item)


def test_incomplete_encoding_is_rejected():
    item = encoding()
    item["sample_complete"] = False

    with pytest.raises(ValueError):
        build(e=item)


def test_inconsistent_category_counts_are_rejected():
    item = encoding()
    item["encoding_evidence"]["script_occurrences"] = 7

    with pytest.raises(ValueError):
        build(e=item)


def test_raw_data_is_never_copied():
    r = reflection()
    e = encoding()
    r["raw_marker"] = "PRIVATE_MARKER_001"
    e["html_body"] = "PRIVATE_HTML_BODY_002"

    serialized = json.dumps(build(r, e))

    assert "PRIVATE_MARKER_001" not in serialized
    assert "PRIVATE_HTML_BODY_002" not in serialized


def test_report_id_is_stable_and_evidence_dependent():
    first = build()
    second = build()
    changed = encoding()
    changed["encoding_evidence"]["encoding_categories"][
        "backslash_escaped"
    ] = 2
    changed["encoding_evidence"]["encoding_categories"][
        "url_encoded"
    ] = 4

    assert first["report_id"] == second["report_id"]
    assert first["report_id"] != build(e=changed)["report_id"]


def test_no_reflection_cannot_claim_encoding_link():
    item = reflection()
    item["reflection_state"] = "not_reflected"
    item["contexts"] = []

    with pytest.raises(ValueError):
        build(r=item)


def test_investigation_remains_bounded():
    data = build()

    assert len(
        json.dumps(
            data, sort_keys=True, separators=(",", ":")
        ).encode("ascii")
    ) < 8192
