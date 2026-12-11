from unittest.mock import patch

import pytest

from security_scanner.assessment import build_assessment
from security_scanner.report import scan_target

URL = "https://fixture.invalid/"


def finding(check_id, status="passed"):
    return {
        "check_id": check_id,
        "status": status,
        "severity": "info",
        "confidence": "high",
    }


@pytest.mark.parametrize("selection", [None, ["header_hsts"]])
def test_duplicate_assessment_findings_rejected(selection):
    rows = [
        finding("header_hsts"),
        finding("header_hsts", "warning"),
    ]
    with pytest.raises(ValueError, match="Duplicate"):
        build_assessment(
            rows, headers={}, http_status=200,
            check_ids=selection,
        )


@pytest.mark.parametrize("selection", [None, ["header_hsts"]])
def test_unknown_assessment_findings_rejected(selection):
    with pytest.raises(ValueError, match="Unregistered"):
        build_assessment(
            [finding("unknown_check")],
            headers={}, http_status=200,
            check_ids=selection,
        )


@pytest.mark.parametrize("observed", [True, False])
def test_cors_independent_observation(observed):
    report = build_assessment(
        [finding("cors_misconfiguration")],
        headers={}, http_status=None,
        response_error="timeout",
        cors_probe_observed=observed,
        check_ids=["cors_misconfiguration"],
    )

    row = report["results"][0]
    assert row["assessment_state"] == (
        "completed" if observed else "operational_failure"
    )
    assert row["security_verdict"] == (
        "PASS" if observed else None
    )


@pytest.mark.parametrize("assessment", [True, False])
def test_selected_duplicate_rejected_before_summary(assessment):
    class Result:
        def to_dict(self):
            return finding("header_hsts")

    with (
        patch(
            "security_scanner.report._safe_get_response",
            return_value=(200, {}, None),
        ),
        patch(
            "security_scanner.report.evaluate_selected_response_policy",
            return_value=[Result(), Result()],
        ),
    ):
        with pytest.raises(ValueError, match="Duplicate"):
            scan_target(
                URL,
                check_ids=["header_hsts"],
                include_assessment_v1=assessment,
            )
