from unittest.mock import patch

import pytest

from security_scanner.assessment import build_assessment
from security_scanner.checks.registry import CHECK_DEFINITIONS
from security_scanner.report import scan_target


def finding(check_id, status):
    return {"check_id": check_id, "status": status, "severity": "medium", "confidence": "high"}


def result(assessment, check_id):
    return next(row for row in assessment["results"] if row["check_id"] == check_id)


@pytest.mark.parametrize("check_id", [item.check_id for item in CHECK_DEFINITIONS])
@pytest.mark.parametrize("status", ["error", "not_verified", "skipped"])
def test_uncertainty_never_counts_as_security_finding(check_id, status):
    assessment = build_assessment([finding(check_id, status)], headers={}, http_status=None)
    value = result(assessment, check_id)
    assert value["security_verdict"] is None
    assert value["severity"] is None
    assert sum(assessment["summary"]["security_verdicts"].values()) == 0
    assert assessment["summary"]["assessment_states"]["not_run"] == 29


@pytest.mark.parametrize(
    ("fields", "expected", "reason"),
    [
        ({}, "SECURITY_MISCONFIGURATION", "csp_enforcement_header_missing"),
        ({"Content-Security-Policy-Report-Only": "default-src 'none'"}, "SECURITY_MISCONFIGURATION", "csp_report_only"),
        ({"Content-Security-Policy": "default-src 'none', object-src 'none'"}, "PASS", "csp_enforcement_directive_observed"),
        ({"Content-Security-Policy": "default-src 'none', = bad"}, None, "csp_evidence_invalid"),
        ({"Content-Security-Policy": ""}, None, "csp_evidence_invalid"),
    ],
)
def test_csp_discrimination_and_legacy_compatibility(fields, expected, reason):
    with patch("security_scanner.report._safe_get_response", return_value=(200, fields, None)):
        legacy = scan_target("https://example.com")
        report = scan_target("https://example.com", include_assessment_v1=True)
    assert "assessment_v1" not in legacy
    assert report["findings"] == legacy["findings"]
    assert report["summary"] == legacy["summary"]
    assessed = result(report["assessment_v1"], "header_csp")
    assert (assessed["security_verdict"], assessed["reason_code"]) == (expected, reason)


@pytest.mark.parametrize(
    ("value", "verdict"),
    [
        ("geolocation=()", "PASS"),
        ("geolocation=*", "SECURITY_MISCONFIGURATION"),
        ("camera=()", "SECURITY_MISCONFIGURATION"),
        ("geolocation=(", None),
        ("geolocation=*, geolocation=()", None),
    ],
)
def test_permissions_policy_requires_unambiguous_named_restriction(value, verdict):
    assessment = build_assessment(
        [finding("header_permissions_policy", "warning")],
        headers={"Permissions-Policy": value}, http_status=200,
    )
    assert result(assessment, "header_permissions_policy")["security_verdict"] == verdict


@pytest.mark.parametrize("check_id", [
    "xss_passive_indicators", "sqli_passive_indicators",
    "subdomain_takeover_indicators", "sensitive_file_exposure",
])
def test_indicator_is_potential_even_with_legacy_confirmation(check_id):
    assessment = build_assessment([
        {**finding(check_id, "warning"), "finding_type": "vulnerability", "verification": "confirmed"}
    ], headers={}, http_status=500 if check_id == "sqli_passive_indicators" else 200)
    row = result(assessment, check_id)
    assert (row["security_verdict"], row["verification_level"]) == ("VULNERABILITY", "POTENTIAL")
    assert assessment["summary"]["vulnerabilities"] == {"POTENTIAL": 1, "CONFIRMED": 0}


def test_cross_origin_navigation_and_canonical_summary():
    assessment = build_assessment([
        finding("open_redirect", "warning"), finding("header_hsts", "passed"),
        finding("header_x_content_type_options", "warning"), finding("cookie_secure", "skipped"),
        finding("http_to_https_redirect", "not_verified"),
    ], headers={}, http_status=302, probe_error="timeout")
    assert result(assessment, "open_redirect")["security_verdict"] is None
    assert result(assessment, "http_to_https_redirect")["assessment_state"] == "operational_failure"
    assert result(assessment, "cookie_secure")["assessment_state"] == "not_applicable"
    assert sum(assessment["summary"]["assessment_states"].values()) == 30
    assert assessment["summary"]["security_verdicts"] == {
        "PASS": 1, "SECURITY_MISCONFIGURATION": 1, "VULNERABILITY": 0,
    }


@pytest.mark.parametrize("error", ["timeout", "dns_timeout", "dns_capacity", "connection", "internal"])
def test_shared_failure_never_marks_missing_hardening(error):
    assessment = build_assessment(
        [finding("header_hsts", "warning")], headers={}, http_status=None, response_error=error,
    )
    assert result(assessment, "header_hsts")["assessment_state"] == "operational_failure"

def test_shared_client_fixture():
    import json
    from pathlib import Path

    examples = json.loads((Path(__file__).parent / "fixtures" / "assessment_v1_policy_examples.json").read_text())
    for example in examples:
        findings = [finding(example["check_id"], example["status"])] if example["status"] else []
        report = build_assessment(findings, headers=example["headers"], http_status=200)
        row = result(report, example["check_id"])
        assert [row["assessment_state"], row["security_verdict"], row["verification_level"], row["reason_code"]] == [
            example["state"], example["verdict"], example["level"], example["reason"],
        ]


def test_typed_certificate_rejection_and_dependent_checks_remain_distinct():
    report = build_assessment(
        [finding("https_connection", "warning"), finding("tls_certificate_expiry", "not_verified")],
        headers={}, http_status=None, response_error="tls",
    )
    assert result(report, "https_connection")["security_verdict"] == "SECURITY_MISCONFIGURATION"
    assert result(report, "tls_certificate_expiry")["assessment_state"] == "inconclusive"


def test_https_claim_needs_a_response_status():
    assessment = build_assessment(
        [finding("https_connection", "passed")], headers={}, http_status=None,
    )
    row = result(assessment, "https_connection")
    assert (row["assessment_state"], row["security_verdict"], row["reason_code"]) == (
        "inconclusive", None, "https_response_status_unavailable",
    )


def test_dns_unresolved_skip_and_explicit_nonapplicability_are_distinct():
    results = [
        {**finding("dns_spf", "skipped"), "verification": "not_applicable"},
        finding("dns_dmarc", "skipped"),
    ]
    report = build_assessment(results, headers={}, http_status=None)
    assert result(report, "dns_spf")["assessment_state"] == "not_applicable"
    assert result(report, "dns_dmarc")["assessment_state"] == "inconclusive"


def test_missing_redirect_location_and_observed_nonredirect_are_different():
    report = build_assessment(
        [finding("http_to_https_redirect", "warning"), finding("redirect_destination_safety", "not_verified")],
        headers={}, http_status=200, redirect_status=302,
    )
    assert result(report, "http_to_https_redirect")["assessment_state"] == "inconclusive"
    report = build_assessment(
        [finding("http_to_https_redirect", "warning"), finding("redirect_destination_safety", "skipped")],
        headers={}, http_status=200, redirect_status=200,
    )
    assert result(report, "http_to_https_redirect")["security_verdict"] == "SECURITY_MISCONFIGURATION"
    assert result(report, "redirect_destination_safety")["assessment_state"] == "not_applicable"

def test_independent_redirect_observation_survives_shared_response_failure():
    report = build_assessment(
        [finding("http_to_https_redirect", "passed"), finding("header_hsts", "not_verified")],
        headers={}, http_status=None, response_error="timeout",
        redirect_status=302, redirect_location_present=True,
    )
    assert result(report, "http_to_https_redirect")["security_verdict"] == "PASS"
    assert result(report, "header_hsts")["assessment_state"] == "operational_failure"


@pytest.mark.parametrize(("observations", "verdict"), [
    (((200, "security", "present", "text/plain"), (None, "robots", "unknown", "unknown")), "PASS"),
    (((404, "security", "not_found", "text/plain"), (410, "security", "not_found", "text/plain"),
      (None, "robots", "unknown", "unknown")), "SECURITY_MISCONFIGURATION"),
    (((206, "security", "present", "text/plain"),), None),
    (((404, "security", "not_found", "text/plain"), (None, "security", "unknown", "unknown")), None),
])
def test_security_txt_uses_only_required_observations(observations, verdict):
    report = build_assessment(
        [finding("public_security_files", "not_verified")], headers={}, http_status=200,
        public_file_results=observations,
    )
    assert result(report, "public_security_files")["security_verdict"] == verdict


@pytest.mark.parametrize(("http_status", "error", "verified", "expected"), [
    (200, None, False, None),
    (200, None, True, "PASS"),
    (None, "timeout", True, "PASS"),
])
def test_tls_metadata_uses_transport_verification_independent_of_http(
    monkeypatch, http_status, error, verified, expected,
):
    def response(_url, tls_metadata, **_kwargs):
        tls_metadata.update(verified=verified, version="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256")
        return http_status, {}, error

    monkeypatch.setattr("security_scanner.report._safe_get_response", response)
    report = scan_target("https://fixture.invalid", include_expanded_checks=True, authorization_confirmed=True, include_assessment_v1=True)
    observed = result(report["assessment_v1"], "tls_protocol_config")
    assert observed["security_verdict"] == expected
    if error:
        assert result(report["assessment_v1"], "https_connection")["assessment_state"] == "operational_failure"
