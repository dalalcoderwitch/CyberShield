from unittest.mock import patch

import pytest

from security_scanner.assessment import build_assessment
from validation.phase05.replay import CASES, ORACLE, observe


@pytest.mark.parametrize(
    ("case_id", "state", "level"),
    [
        ("positive", "completed", "CONFIRMED"),
        ("zero", "completed", "CONFIRMED"),
        ("delimiter-confusion", "completed", "CONFIRMED"),
        ("operational-timeout", "operational_failure", None),
    ],
)
def test_hsts_positive_max_age_on_the_observed_response(case_id, state, level):
    """Section 6.1 of RFC 6797 scopes max-age to a real directive in the field."""
    case = next(case for case in CASES if case["id"] == case_id)
    verdict = ORACLE[case_id]
    with patch("security_scanner.report.build_assessment", wraps=build_assessment) as classify:
        row = observe(case)["assessment"]
    assert (row["security_verdict"], row["assessment_state"], row["verification_level"]) == (verdict, state, level)
    findings, = classify.call_args.args
    selected = build_assessment(findings, check_ids=["header_hsts"], **classify.call_args.kwargs)
    assert selected["results"] == [row]
    summary = selected["summary"]
    assert summary["total"] == 1
    assert summary["assessment_states"][state] == 1
    assert sum(summary["security_verdicts"].values()) == int(verdict is not None)
    if verdict:
        assert summary["security_verdicts"][verdict] == 1
    assert summary["vulnerabilities"] == {"POTENTIAL": 0, "CONFIRMED": 0}
