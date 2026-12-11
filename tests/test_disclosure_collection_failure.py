import pytest

from security_scanner.assessment import build_assessment
from security_scanner.checks.context import CheckContext
from security_scanner.checks.evidence import EvidenceCollection
from security_scanner.checks.disclosure_evidence import DisclosureEvidence
from security_scanner.checks.response_runner import (
    evaluate_passive_evidence,
    evaluate_selected_response_policy,
)

@pytest.mark.parametrize("status", [None, 200, 400, 500, 599])
@pytest.mark.parametrize("selected", [False, True])
def test_passive_collection_failure(status, selected):
    evidence = EvidenceCollection(
        http_status=status,
        disclosure_collection_error="internal",
    )
    ids = ["sqli_passive_indicators", "xss_passive_indicators"]
    results = (
        evaluate_selected_response_policy(evidence, ids)
        if selected else evaluate_passive_evidence(evidence)
    )
    assert len(results) == 2
    for result in results:
        assert result.status == "error"
        assert result.finding_type == "operational_error"
        assert result.verification == "inconclusive"

    assessment = build_assessment(
        [result.to_dict() for result in results],
        headers={}, http_status=status, check_ids=ids,
    )
    for row in assessment["results"]:
        assert row["assessment_state"] == "operational_failure"
        assert row["security_verdict"] is None

@pytest.mark.parametrize("status", [None, 200, 500])
def test_collection_failure_context_conversion(status):
    context = CheckContext(
        safe_target_url="https://example.invalid",
        http_status=status,
        disclosure_collection_error="internal",
    )
    evidence = EvidenceCollection.from_context(context)
    assert evidence.disclosure_collection_error == "internal"

def test_failure_overrides_complete_sql_sample():
    evidence = EvidenceCollection(
        http_status=500,
        disclosure_collection_error="internal",
        disclosure_evidence=DisclosureEvidence(
            error_status=500, error_sample_complete=True,
        ),
    )
    result = next(
        row for row in evaluate_passive_evidence(evidence)
        if row.check_id == "sqli_passive_indicators"
    )
    assert result.status == "error"

def test_independent_header_not_overridden():
    evidence = EvidenceCollection(
        http_status=200,
        _headers={"referrer-policy": "no-referrer"},
        disclosure_collection_error="internal",
    )
    result = evaluate_selected_response_policy(
        evidence, ["header_referrer_policy"]
    )[0]
    assert result.status == "passed"

@pytest.mark.parametrize("value", ["unknown", "", True, 123])
def test_invalid_collection_error(value):
    with pytest.raises((ValueError, TypeError)):
        EvidenceCollection(
            http_status=None,
            disclosure_collection_error=value,
        )
