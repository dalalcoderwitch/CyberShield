from contextlib import ExitStack
from unittest.mock import patch
from urllib.parse import urlparse

import dns.resolver
import pytest

from security_scanner.report import scan_target
from security_scanner.checks.result import CheckResult
from security_scanner.checks.disclosure_evidence import (
    SENSITIVE_PATHS, DIRECTORY_PATHS,
)

URL = "https://fixture.invalid/"
PIN = (urlparse(URL), "fixture.invalid", ["93.184.216.34"])

GROUPS = {
    "sensitive_file_exposure": tuple(SENSITIVE_PATHS),
    "directory_listing": tuple(DIRECTORY_PATHS),
    "source_maps_exposure": ("/fixture.js", "/fixture.js.map"),
}


def collect(_url, **captures):
    captures["validated_target_capture"].update(
        target=PIN, takeover_hostname="fixture.invalid",
    )
    captures["disclosure_evidence_capture"].update(
        sample=b'<html><script src="/fixture.js"></script></html>',
        sample_complete=True,
        media_type="text/html",
        header_available=True,
    )
    return 200, {}, None


def read(target, path, **options):
    assert target == PIN
    result = dict(
        status=404, sample=b"", media_type="unknown",
        complete=True, attempted=True,
    )
    if path == "/fixture.js":
        result.update(
            status=200,
            sample=b"//# sourceMappingURL=fixture.js.map",
            media_type="application/javascript",
        )
    elif path == "/fixture.js.map":
        result.update(
            status=200,
            sample=b'{"version":3,"sources":["fixture.ts"],"names":[],"mappings":"AAAA"}',
            media_type="application/json",
        )
    return result


@pytest.mark.parametrize("check_id", GROUPS)
def test_supplemental_singleton_isolation_and_full_parity(check_id):
    with ExitStack() as stack:
        get = stack.enter_context(patch(
            "security_scanner.report._safe_get_response",
            side_effect=collect,
        ))
        stack.enter_context(patch(
            "security_scanner.report._safe_http_redirect_probe",
            return_value=None,
        ))
        stack.enter_context(patch(
            "security_scanner.report._safe_cors_preflight",
            return_value=None,
        ))
        resolver = stack.enter_context(patch("dns.resolver.Resolver"))
        resolver.return_value.resolve.side_effect = dns.resolver.NoAnswer

        probes = stack.enter_context(patch(
            "security_scanner.scanner._safe_disclosure_get",
            side_effect=read,
        ))

        full = scan_target(
            URL, include_expanded_checks=True,
            authorization_confirmed=True,
            include_assessment_v1=True,
        )
        assert 0 < probes.call_count <= 13
        probes.reset_mock()
        get.reset_mock()

        selected = scan_target(
            URL, check_ids=[check_id],
            authorization_confirmed=True,
            include_assessment_v1=True,
        )

        assert get.call_count == 1
        assert tuple(c.args[1] for c in probes.call_args_list) == GROUPS[check_id]

    assert selected["findings"] == [
        row for row in full["findings"]
        if row["check_id"] == check_id
    ]
    assert selected["assessment_v1"]["results"] == [
        row for row in full["assessment_v1"]["results"]
        if row["check_id"] == check_id
    ]
    assert selected["assessment_v1"]["summary"]["total"] == 1


@pytest.mark.parametrize(
    "target,error,hostname,expected_calls",
    [
        (PIN, None, "fixture.invalid", 1),
        (None, "dns_error", "fixture.invalid", 1),
        (None, "dns_error", None, 0),
        (None, "dns_timeout", None, 0),
        (None, "dns_capacity", None, 0),
        (None, "not_allowed", None, 0),
        (None, "invalid", None, 0),
    ],
)
def test_takeover_dns_only_eligibility(target, error, hostname, expected_calls):
    check_id = "subdomain_takeover_indicators"

    def resolve(_url, *, deadline, diagnostic_capture):
        if hostname:
            diagnostic_capture["takeover_hostname"] = hostname
        return target, error

    result = CheckResult(
        check_id, "Takeover indicators", "not_verified",
        "info", "low", "Synthetic evidence",
        "No confirmed takeover.", "Review DNS configuration.",
    )

    with ExitStack() as stack:
        stack.enter_context(patch(
            "security_scanner.report.resolve_target_with_status",
            side_effect=resolve,
        ))
        evaluator = stack.enter_context(patch(
            "security_scanner.report.evaluate_takeover_domain",
            return_value=result,
        ))
        forbidden = [
            stack.enter_context(patch("security_scanner.report." + name))
            for name in (
                "_safe_get_response", "_safe_http_redirect_probe",
                "_safe_cors_preflight", "_collect_disclosure_evidence",
                "evaluate_spf_domain", "evaluate_dmarc_domain",
                "evaluate_dnssec_domain",
            )
        ]

        report = scan_target(
            URL, check_ids=[check_id],
            include_assessment_v1=True,
        )

        assert evaluator.call_count == expected_calls
        if expected_calls:
            evaluator.assert_called_once_with("fixture.invalid", deadline=None)
        for collector in forbidden:
            collector.assert_not_called()

    assert len(report["assessment_v1"]["results"]) == 1


def test_takeover_rejects_private_supplied_pin():
    private_pin = (urlparse(URL), "fixture.invalid", ["127.0.0.1"])

    with (
        patch("security_scanner.report.evaluate_takeover_domain") as dns,
        patch("security_scanner.report._safe_get_response") as http,
    ):
        report = scan_target(
            URL, resolved_target=private_pin,
            check_ids=["subdomain_takeover_indicators"],
            include_assessment_v1=True,
        )

    dns.assert_not_called()
    http.assert_not_called()
    assert report["assessment_v1"]["summary"]["assessment_states"]["not_run"] == 1
