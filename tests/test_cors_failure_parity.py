from urllib.parse import urlparse
from unittest.mock import patch

import pytest

from security_scanner import report
from security_scanner.checks.result import CheckResult

URL = "https://example.com/"
TARGET = (urlparse(URL), "example.com", ["93.184.216.34"])


@pytest.mark.parametrize("primary_error", [
    "timeout", "connection", "internal", "tls",
])
@pytest.mark.parametrize("probe_error", [None, "timeout"])
def test_cors_failure_parity(primary_error, probe_error):
    calls = []
    deadline = 9999999999.0

    def primary(url, **kwargs):
        kwargs["validated_target_capture"]["target"] = TARGET
        return None, {}, primary_error

    def cors(target, *, deadline=None, capture=None):
        calls.append((target, deadline))

        if probe_error is None:
            capture.update(
                status=204,
                available=True,
                headers={},
            )

        return probe_error

    def dns_result(check_id):
        return CheckResult(
            check_id=check_id,
            title=check_id,
            status="not_verified",
            severity="info",
            confidence="low",
            evidence="Synthetic DNS fixture.",
            explanation="No external DNS operation.",
            recommendation="None.",
        )

    with (
        patch.object(report, "_safe_get_response", side_effect=primary),
        patch.object(report, "resolve_target_with_status",
                     return_value=(TARGET, None)),
        patch.object(report, "_safe_cors_preflight", side_effect=cors),
        patch.object(report, "_safe_http_redirect_probe",
                     return_value="timeout"),
        patch.object(report, "_collect_disclosure_evidence") as disclosure,
        patch.object(report, "evaluate_spf_domain",
                     return_value=dns_result("dns_spf")),
        patch.object(report, "evaluate_dmarc_domain",
                     return_value=dns_result("dns_dmarc")),
        patch.object(report, "evaluate_dnssec_domain",
                     return_value=dns_result("dnssec")),
        patch.object(report, "evaluate_takeover_domain",
                     return_value=dns_result("subdomain_takeover_indicators")),
    ):
        full = report.scan_target(
            URL,
            deadline=deadline,
            include_expanded_checks=True,
            authorization_confirmed=True,
            include_assessment_v1=True,
        )

        selected = report.scan_target(
            URL,
            deadline=deadline,
            check_ids=["cors_misconfiguration"],
            include_assessment_v1=True,
        )

    disclosure.assert_not_called()

    assert calls == [
        (TARGET, deadline),
        (TARGET, deadline),
    ]

    def finding(result):
        return next(
            item for item in result["findings"]
            if item["check_id"] == "cors_misconfiguration"
        )

    assert finding(full) == finding(selected)

    if probe_error is not None:
        assert finding(full)["status"] in (
            "error", "not_verified",
        )
