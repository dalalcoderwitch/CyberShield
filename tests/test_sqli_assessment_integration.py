"""Evidence-scoped SQL indicator assessment regression tests."""

import pytest

from security_scanner.assessment import build_assessment
from security_scanner.checks.disclosure_evidence import DisclosureEvidence
from security_scanner.checks.evidence import EvidenceCollection
from security_scanner.checks.response_runner import evaluate_passive_evidence

CHECK = "sqli_passive_indicators"


@pytest.mark.parametrize("status,original,complete,patterns,error,expected,state,verdict", [
    (400, 400, True, (), None, "passed", "completed", "PASS"),
    (500, 500, True, (), None, "passed", "completed", "PASS"),
    (599, 599, True, (), None, "passed", "completed", "PASS"),
    (500, 500, True, ("sql_error",), None, "warning", "completed", "VULNERABILITY"),
    (500, 500, False, (), None, "not_verified", "inconclusive", None),
    (500, 500, False, ("sql_error",), None, "not_verified", "inconclusive", None),
    (500, 500, None, (), None, "not_verified", "inconclusive", None),
    (200, 500, True, ("sql_error",), None, "not_verified", "inconclusive", None),
    (200, None, None, (), None, "not_verified", "inconclusive", None),
    (None, None, None, (), None, "not_verified", "inconclusive", None),
    (None, None, None, (), "timeout", "not_verified", "operational_failure", None),
    (None, None, None, (), "connection", "not_verified", "operational_failure", None),
    (None, None, None, (), "internal", "not_verified", "operational_failure", None),
])
def test_sqli_evidence_scoped_assessment(
    status, original, complete, patterns, error, expected, state, verdict
):
    evidence = EvidenceCollection(
        http_status=status,
        disclosure_evidence=DisclosureEvidence(
            error_status=original,
            error_sample_complete=complete,
            error_patterns=patterns,
        ),
    )
    result = next(
        row for row in evaluate_passive_evidence(evidence)
        if row.check_id == CHECK
    )

    assert result.status == expected
    assert result.confidence == "low"

    assessment = build_assessment(
        [result.to_dict()],
        headers={},
        http_status=status,
        response_error=error,
        check_ids=[CHECK],
    )
    row = assessment["results"][0]

    assert row["assessment_state"] == state
    assert row["security_verdict"] == verdict
    assert row["evidence_scope"] == "bounded_database_error_indicator"

    if verdict == "PASS":
        assert row["reason_code"] == "no_database_error_indicator_observed"
        assert row["confidence"] == "low"
        assert row["severity"] == "info"
        assert "does not prove SQL injection is absent" in result.explanation

    elif verdict == "VULNERABILITY":
        assert row["verification_level"] == "POTENTIAL"
        assert row["confidence"] == "low"

    else:
        assert row["verification_level"] is None

    assert assessment["summary"]["vulnerabilities"]["CONFIRMED"] == 0


@pytest.mark.parametrize("status", [399, 400, 499, 500, 599, 600, 200, True, "500"])
def test_sqli_error_status_contract(status):
    valid = type(status) is int and 400 <= status <= 599

    if valid:
        assert DisclosureEvidence(error_status=status).error_status == status
    else:
        with pytest.raises((ValueError, TypeError)):
            DisclosureEvidence(error_status=status)


@pytest.mark.parametrize("status", [None, 200, 399, 600, True])
def test_sqli_assessment_rejects_pass_without_error_status(status):
    finding = {
        "check_id": CHECK,
        "status": "passed",
        "severity": "info",
        "confidence": "low",
    }
    assessment = build_assessment(
        [finding],
        headers={},
        http_status=status,
        response_error=None,
        check_ids=[CHECK],
    )
    row = assessment["results"][0]

    assert row["assessment_state"] == "inconclusive"
    assert row["security_verdict"] is None


def test_sqli_operational_failure_takes_precedence():
    finding = {
        "check_id": CHECK,
        "status": "passed",
        "severity": "info",
        "confidence": "low",
    }
    assessment = build_assessment(
        [finding],
        headers={},
        http_status=500,
        response_error="timeout",
        check_ids=[CHECK],
    )
    row = assessment["results"][0]

    assert row["assessment_state"] == "operational_failure"
    assert row["security_verdict"] is None
