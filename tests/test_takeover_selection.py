from unittest.mock import patch
from urllib.parse import urlparse

import pytest

from security_scanner.report import scan_target
from security_scanner.checks.takeover_checks import evaluate_takeover_domain

URL = "https://fixture.invalid/"
HOST = "fixture.invalid"
PIN = (urlparse(URL), HOST, ["93.184.216.34"])
CHECK = "subdomain_takeover_indicators"


@pytest.mark.parametrize(
    "target, error, diagnostic, expected",
    [
        (PIN, None, None, HOST),
        (None, "dns_error", HOST, HOST),
        (None, "dns_error", None, None),
        (None, "dns_error", "other.invalid", None),
        (None, "not_allowed", HOST, None),
        (None, "timeout", HOST, None),
        (None, "dns_timeout", HOST, None),
        (None, "invalid", HOST, None),
    ],
)
def test_selected_takeover_dns_only(target, error, diagnostic, expected):
    def resolve(url, **kwargs):
        if diagnostic is not None:
            kwargs["diagnostic_capture"]["takeover_hostname"] = diagnostic
        return target, error

    unavailable = evaluate_takeover_domain(None)

    with (
        patch("security_scanner.report.resolve_target_with_status",
              side_effect=resolve) as resolver,
        patch("security_scanner.report.evaluate_takeover_domain",
              return_value=unavailable) as evaluate,
        patch("security_scanner.report._safe_get_response") as get,
        patch("security_scanner.report._safe_cors_preflight") as cors,
        patch("security_scanner.report._safe_http_redirect_probe") as redirect,
        patch("security_scanner.report._collect_disclosure_evidence") as disclosure,
        patch("security_scanner.report._collect_public_security_files") as public,
        patch("security_scanner.report.evaluate_spf_domain") as spf,
        patch("security_scanner.report.evaluate_dmarc_domain") as dmarc,
    ):
        result = scan_target(
            URL,
            check_ids=[CHECK],
            include_assessment_v1=True,
        )

    resolver.assert_called_once()
    evaluate.assert_called_once_with(expected, deadline=None)

    for collector in (get, cors, redirect, disclosure, public, spf, dmarc):
        collector.assert_not_called()

    assert [r["check_id"] for r in result["findings"]] == [CHECK]
    rows = result["assessment_v1"]["results"]
    assert [r["check_id"] for r in rows] == [CHECK]
    assert rows[0]["security_verdict"] is None


@pytest.mark.parametrize(
    "state, expected_status",
    [
        ("dangling", "warning"),
        ("resolved", "not_verified"),
        ("nodata", "not_verified"),
        ("no_cname", "not_verified"),
        ("timeout", "error"),
        ("dns_error", "error"),
        ("dns_capacity", "skipped"),
        ("ineligible", "not_verified"),
        ("inconclusive", "not_verified"),
    ],
)
def test_selected_takeover_verdict(state, expected_status):
    from security_scanner.checks import takeover_checks

    evidence = takeover_checks.TakeoverEvidence(
        state, 1 if state in {"dangling", "resolved", "nodata"} else 0
    )

    with (
        patch("security_scanner.report.resolve_target_with_status",
              return_value=(PIN, None)),
        patch.object(takeover_checks, "collect_takeover_evidence",
                     return_value=evidence) as collect,
        patch("security_scanner.report._safe_get_response") as get,
        patch("security_scanner.report._safe_cors_preflight") as cors,
        patch("security_scanner.report._safe_http_redirect_probe") as redirect,
        patch("security_scanner.report._collect_disclosure_evidence") as disclosure,
    ):
        result = scan_target(
            URL,
            check_ids=[CHECK],
            include_assessment_v1=True,
        )

    collect.assert_called_once_with(HOST, deadline=None)

    for collector in (get, cors, redirect, disclosure):
        collector.assert_not_called()

    findings = result["findings"]
    assert len(findings) == 1
    assert findings[0]["check_id"] == CHECK
    assert findings[0]["status"] == expected_status

    rows = result["assessment_v1"]["results"]
    assert len(rows) == 1
    row = rows[0]

    assert row["check_id"] == CHECK
    assert row["security_verdict"] != "PASS"

    if state == "dangling":
        assert row["security_verdict"] is not None
        assert not (
            row["security_verdict"] == "VULNERABILITY"
            and row["verification_level"] == "confirmed"
        )
    else:
        assert row["security_verdict"] is None


@pytest.mark.parametrize("collector_failure", [False, True])
def test_takeover_deadline_and_failure(collector_failure):
    import time

    deadline = time.monotonic() + 10
    unavailable = evaluate_takeover_domain(None)

    options = (
        {"side_effect": RuntimeError("synthetic collector failure")}
        if collector_failure
        else {"return_value": unavailable}
    )

    with (
        patch("security_scanner.report.resolve_target_with_status",
              return_value=(PIN, None)) as resolve,
        patch("security_scanner.report.evaluate_takeover_domain",
              **options) as evaluate,
        patch("security_scanner.report._safe_get_response") as get,
    ):
        result = scan_target(
            URL,
            check_ids=[CHECK],
            include_assessment_v1=True,
            deadline=deadline,
        )

    assert resolve.call_args.kwargs["deadline"] == deadline
    evaluate.assert_called_once_with(HOST, deadline=deadline)
    get.assert_not_called()

    assert len(result["findings"]) == 1
    assert result["findings"][0]["check_id"] == CHECK

    if collector_failure:
        assert result["findings"][0]["status"] == "error"

    rows = result["assessment_v1"]["results"]
    assert len(rows) == 1
    assert rows[0]["security_verdict"] is None
    assert "synthetic collector failure" not in str(result)
