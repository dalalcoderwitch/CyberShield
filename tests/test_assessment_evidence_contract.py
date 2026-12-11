import pytest

from security_scanner.assessment import build_assessment


def assess(check_id, status="passed", **evidence):
    options = {"headers": {}, "http_status": 200}
    options.update(evidence)

    report = build_assessment(
        [{
            "check_id": check_id,
            "status": status,
            "severity": "medium",
            "confidence": "high",
        }],
        check_ids=[check_id],
        **options,
    )

    row = report["results"][0]
    summary = report["summary"]

    assert sum(summary["assessment_states"].values()) == 1
    assert sum(summary["security_verdicts"].values()) == (
        1 if row["security_verdict"] else 0
    )
    return row


@pytest.mark.parametrize("status", [True, False, "200", 200.0, 99, 600, -1])
@pytest.mark.parametrize("check_id", [
    "https_connection",
    "header_hsts",
    "header_csp",
    "header_permissions_policy",
    "cache_security",
])
def test_invalid_http_status_cannot_support_verdict(status, check_id):
    row = assess(check_id, http_status=status)
    assert row["assessment_state"] == "inconclusive"
    assert row["security_verdict"] is None
    assert row["verification_level"] is None
    assert row["severity"] is None
    assert row["confidence"] is None


@pytest.mark.parametrize("error", ["invalid", "not_allowed"])
@pytest.mark.parametrize("check_id,extra", [
    ("tls_protocol_config", {"verified_tls_observation": True}),
    ("cors_misconfiguration", {"cors_probe_observed": True}),
    ("http_to_https_redirect", {
        "redirect_status": 302,
        "redirect_location_present": True,
    }),
    ("public_security_files", {
        "public_file_results": ((200, "security", "present", "text/plain"),),
    }),
])
def test_rejected_target_overrides_stale_independent_evidence(error, check_id, extra):
    row = assess(check_id, response_error=error, **extra)
    assert row["assessment_state"] == "not_run"
    assert row["security_verdict"] is None


@pytest.mark.parametrize("status", [None, True, 200, 399, 600, "500"])
def test_sqli_warning_requires_error_response(status):
    row = assess(
        "sqli_passive_indicators",
        status="warning",
        http_status=status,
    )
    assert row["assessment_state"] == "inconclusive"
    assert row["security_verdict"] is None


@pytest.mark.parametrize("status", [400, 500, 599])
def test_sqli_valid_warning_remains_potential(status):
    row = assess(
        "sqli_passive_indicators",
        status="warning",
        http_status=status,
    )
    assert row["security_verdict"] == "VULNERABILITY"
    assert row["verification_level"] == "POTENTIAL"
    assert row["confidence"] == "low"
