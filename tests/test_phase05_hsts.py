from unittest.mock import patch

import pytest

from security_scanner.report import scan_target
from validation.phase05.replay import CASES, ORACLE, observe


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["id"])
def test_hsts_observation(case):
    actual = observe(case)
    assessment = actual["assessment"]
    expected = ORACLE[case["id"]]
    assert assessment["security_verdict"] == expected
    if expected is None:
        assert assessment["assessment_state"] == "operational_failure"
        assert assessment["verification_level"] is None
    else:
        assert assessment["assessment_state"] == "completed"
        assert assessment["verification_level"] == "CONFIRMED"
        assert actual["legacy"] == ("passed" if expected == "PASS" else "warning")


@pytest.mark.parametrize("error", ["invalid", "not_allowed", "timeout", "connection", "dns_timeout"])
def test_failed_shared_collection_cannot_produce_a_security_verdict(error):
    with patch("security_scanner.report._safe_get_response", return_value=(None, {}, error)):
        report = scan_target("https://fixture.invalid/", include_expanded_checks=True, authorization_confirmed=True,
                             include_assessment_v1=True)
    assessment = report["assessment_v1"]
    assert len({row["check_id"] for row in assessment["results"]}) == 30
    assert sum(assessment["summary"]["assessment_states"].values()) == 30
    assert not any(assessment["summary"]["security_verdicts"].values())
    assert all(row["security_verdict"] is None for row in assessment["results"])
