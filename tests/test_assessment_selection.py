from unittest.mock import patch

import pytest

from security_scanner.assessment import build_assessment
from security_scanner.checks.registry import CHECK_DEFINITIONS
from validation.phase06.campaign import load_inputs, observe


REGISTERED_IDS = tuple(definition.check_id for definition in CHECK_DEFINITIONS)
INTEGRATED_CASES = [case for case, _, _ in load_inputs() if case["level"] == "L3"]


def assert_summary_matches_rows(assessment):
    results = assessment["results"]
    summary = assessment["summary"]
    assert summary["total"] == len(results)
    assert summary["assessment_states"] == {
        name: sum(row["assessment_state"] == name for row in results)
        for name in summary["assessment_states"]
    }
    assert summary["security_verdicts"] == {
        name: sum(row["security_verdict"] == name for row in results)
        for name in summary["security_verdicts"]
    }
    assert summary["vulnerabilities"] == {
        name: sum(row["security_verdict"] == "VULNERABILITY" and row["verification_level"] == name
                  for row in results)
        for name in summary["vulnerabilities"]
    }


@pytest.mark.parametrize("case", INTEGRATED_CASES, ids=lambda case: case["id"])
def test_selected_assessment_matches_full_assessment_on_replayed_evidence(case):
    selected_id = case["check"]

    def compare(findings, **evidence):
        full = build_assessment(findings, **evidence)
        selected = build_assessment(findings, check_ids=[selected_id], **evidence)
        assert selected["results"] == [row for row in full["results"] if row["check_id"] == selected_id]
        assert_summary_matches_rows(selected)
        return full

    with patch("security_scanner.report.build_assessment", side_effect=compare) as compare_call:
        observe(case)
    compare_call.assert_called_once()


def test_multiple_selection_preserves_order_and_attributes_shared_response_failure():
    ids = ("header_hsts", "header_csp", "dns_spf")
    findings = [{"check_id": item, "status": "not_verified"} for item in ids]
    evidence = {"headers": {}, "http_status": None, "response_error": "timeout"}
    full = build_assessment(findings, **evidence)
    selected = build_assessment(findings, **evidence, check_ids=[*reversed(ids), "header_hsts"])
    assert selected["results"] == [row for row in full["results"] if row["check_id"] in ids]
    assert {row["check_id"]: row["assessment_state"] for row in selected["results"]} == {
        "header_hsts": "operational_failure", "header_csp": "operational_failure", "dns_spf": "inconclusive",
    }
    assert_summary_matches_rows(selected)


def test_full_selection_matches_default_and_missing_evidence_stays_not_run():
    evidence = {"headers": {}, "http_status": None}
    full = build_assessment([], **evidence)
    assert len(full["results"]) == 30
    assert full == build_assessment([], **evidence, check_ids=REGISTERED_IDS)
    selected = build_assessment([], **evidence, check_ids=["dns_spf"])
    assert selected["summary"]["assessment_states"]["not_run"] == 1
    assert_summary_matches_rows(selected)


@pytest.mark.parametrize(
    ("check_ids", "error"),
    [
        ([], ValueError),
        (["not_registered"], ValueError),
        (["header_hsts", "not_registered"], ValueError),
        ("header_hsts", TypeError),
        ([None], TypeError),
        ([""], TypeError),
    ],
)
def test_invalid_selection(check_ids, error):
    with pytest.raises(error):
        build_assessment([], headers={}, http_status=None, check_ids=check_ids)
