
from urllib.parse import urlsplit

import pytest

import backend.app as api_module
import security_scanner.report as report_module
from security_scanner.checks.result import CheckResult
from security_scanner.checks.disclosure_evidence import DisclosureEvidence


@pytest.mark.parametrize(
    ("first_result", "expected_status", "expected_type"),
    [
        ((200, "found", "dotenv"), "warning", "informational"),
        ((200, "unknown", None), "not_verified", None),
    ],
)
def test_real_report_classification_reaches_flask(
    monkeypatch, first_result, expected_status, expected_type
):
    app = api_module.create_app()
    client = app.test_client()

    def fake_http(url, **kwargs):
        capture = kwargs.get("validated_target_capture")
        if capture is not None:
            capture["target"] = (
                urlsplit(url),
                "example.com",
                ["93.184.216.34"],
            )
            capture["takeover_hostname"] = "example.com"

        return (
            200,
            {
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
            None,
        )

    def fake_disclosure(*args, **kwargs):
        return DisclosureEvidence(
            sensitive_results=(
                first_result,
                *((404, "not_found", None),) * 5,
            )
        )

    def fake_dns_result(check_id):
        return CheckResult(
            check_id=check_id,
            title="Isolated DNS check",
            status="skipped",
            severity="info",
            confidence="low",
            evidence="Controlled test data.",
            explanation="No network lookup performed.",
            recommendation="Use dedicated DNS tests.",
            limitations=("Simulation only.",),
        )

    monkeypatch.setattr(
        api_module, "resolve_target",
        lambda url, deadline=None: object()
    )
    monkeypatch.setattr(
        report_module, "_safe_get_response", fake_http
    )
    monkeypatch.setattr(
        report_module, "_collect_disclosure_evidence",
        fake_disclosure
    )
    monkeypatch.setattr(
        report_module, "_safe_cors_preflight",
        lambda *args, **kwargs: None
    )
    monkeypatch.setattr(
        report_module, "_safe_http_redirect_probe",
        lambda *args, **kwargs: "connection"
    )

    for function_name, check_id in (
        ("evaluate_spf_domain", "dns_spf"),
        ("evaluate_dmarc_domain", "dns_dmarc"),
        ("evaluate_dnssec_domain", "dnssec"),
        ("evaluate_takeover_domain", "subdomain_takeover_indicators"),
    ):
        monkeypatch.setattr(
            report_module,
            function_name,
            lambda *args, _id=check_id, **kwargs: fake_dns_result(_id),
        )

    response = client.post(
        "/api/v1/scan",
        json={
            "target_url": "https://example.com",
            "authorization_confirmed": True,
            "include_expanded_checks": True,
        },
    )

    assert response.status_code == 200

    report = response.get_json()
    findings = {
        item["check_id"]: item
        for item in report["findings"]
    }

    finding = findings["sensitive_file_exposure"]

    assert finding["status"] == expected_status
    assert report["summary"]["total"] == len(report["findings"])

    if expected_type is not None:
        assert finding["finding_type"] == expected_type
        assert finding["verification"] == "potential"
        assert report["summary"].get("vulnerability", 0) == 0
    else:
        assert "finding_type" not in finding
        assert "verification" not in finding
