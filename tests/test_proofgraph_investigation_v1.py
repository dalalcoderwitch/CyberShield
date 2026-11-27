import json
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace

import pytest

from security_scanner.checks.proofgraph_investigation import (
    InvestigationReport,
    build_investigation_report,
)


def observation(
    state="reflected",
    contexts=("script_code",),
    status=200,
    source="get_form",
):
    return SimpleNamespace(
        state=state,
        contexts=contexts,
        http_status=status,
        candidate_source=source,
    )


def test_reflection_produces_complete_investigation():
    report = build_investigation_report(observation())
    data = report.to_dict()

    assert data["outcome"] == "reflection_observed"
    assert len(data["proof_graph"]["nodes"]) == 5
    assert len(data["proof_graph"]["links"]) == 4
    assert data["evidence_plan"]["resolved_nodes"] == 3


def test_js_reflection_recommends_encoding_review():
    data = build_investigation_report(
        observation()
    ).to_dict()

    assert (
        data["next_action"]["action_id"]
        == "review_output_encoding"
    )
    assert "JavaScript" in data["next_action"]["title"]


def test_xss_never_claimed_confirmed():
    data = build_investigation_report(
        observation()
    ).to_dict()

    assert data["xss_verification"] == "not_verified"
    assert data["vulnerability_confirmed"] is False


def test_nonreflection_does_not_claim_safe_site():
    data = build_investigation_report(
        observation(
            state="not_reflected",
            contexts=(),
        )
    ).to_dict()

    assert data["outcome"] == "reflection_not_observed"
    assert data["xss_verification"] == "not_verified"


def test_missing_observation_is_inconclusive():
    data = build_investigation_report(None).to_dict()

    assert data["outcome"] == "insufficient_evidence"
    assert data["evidence_plan"]["resolved_nodes"] == 0


def test_report_id_is_stable():
    first = build_investigation_report(
        observation()
    ).to_dict()
    second = build_investigation_report(
        observation()
    ).to_dict()

    assert first["report_id"] == second["report_id"]
    assert first["report_id"].startswith("PG-")


def test_distinct_evidence_has_distinct_id():
    script = build_investigation_report(
        observation(contexts=("script_code",))
    ).to_dict()
    html = build_investigation_report(
        observation(contexts=("html_text",))
    ).to_dict()

    assert script["report_id"] != html["report_id"]


def test_raw_marker_and_body_are_not_serialized():
    item = observation()
    item.marker = "SECRET_MARKER_123"
    item.body = "PRIVATE_RESPONSE_BODY_456"

    data = json.dumps(
        build_investigation_report(item).to_dict()
    )

    assert "SECRET_MARKER_123" not in data
    assert "PRIVATE_RESPONSE_BODY_456" not in data


def test_untrusted_context_does_not_leak():
    item = observation(
        contexts=("script_code", "SENSITIVE_VALUE"),
    )
    data = json.dumps(
        build_investigation_report(item).to_dict()
    )

    assert "SENSITIVE_VALUE" not in data
    assert "insufficient_evidence" in data


def test_report_has_size_limit():
    data = build_investigation_report(
        observation()
    ).to_dict()

    assert len(
        json.dumps(data, ensure_ascii=True).encode("ascii")
    ) < 8192


def test_inconsistent_plan_is_rejected():
    report = build_investigation_report(
        observation()
    )
    altered = replace(
        report.plan,
        outcome="insufficient_evidence",
    )

    with pytest.raises(ValueError):
        InvestigationReport(report.graph, altered)


def test_immutable_report():
    report = build_investigation_report(
        observation()
    )

    with pytest.raises(FrozenInstanceError):
        report.graph = None


def test_serialized_output_is_independent():
    report = build_investigation_report(
        observation()
    )
    first = report.to_dict()
    first["proof_graph"]["nodes"].clear()

    second = report.to_dict()

    assert len(second["proof_graph"]["nodes"]) == 5


def test_next_action_is_manual_not_automatic():
    data = build_investigation_report(
        observation()
    ).to_dict()

    assert data["next_action"]["automatically_executable"] is False
    assert data["next_action"]["automatic_network_requests"] == 0
