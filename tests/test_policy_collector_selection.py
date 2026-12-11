from contextlib import ExitStack
import time
from unittest.mock import patch
from urllib.parse import urlparse

import pytest
import requests
import dns.resolver

from security_scanner.checks.registry import CHECK_DEFINITIONS
from security_scanner.checks.disclosure_evidence import PUBLIC_SECURITY_PATHS
from security_scanner.checks.result import CheckResult
from security_scanner.report import scan_target
from validation.phase06.campaign import FixtureClock, fields, install_report_doubles, load_inputs, observe


URL = "https://fixture.invalid/"
PIN = (urlparse(URL), "fixture.invalid", ["93.184.216.34"])
FOUNDATIONAL = (
    "https_connection", "header_hsts", "header_csp",
    "header_x_content_type_options", "header_x_frame_options",
)
DNS = {"dns_spf": "evaluate_spf_domain", "dns_dmarc": "evaluate_dmarc_domain",
       "dnssec": "evaluate_dnssec_domain"}
CAPTURES = {
    "tls_certificate_expiry": "tls_metadata", "tls_certificate_chain": "tls_metadata",
    "tls_protocol_config": "tls_metadata", "cookie_secure": "cookie_evidence_capture",
    "cookie_httponly": "cookie_evidence_capture", "cookie_samesite": "cookie_evidence_capture",
    "cache_security": "cookie_evidence_capture", "header_referrer_policy": None,
    "header_permissions_policy": None, "open_redirect": "access_evidence_capture",
}
PASSIVE = (
    "server_information_disclosure", "error_information_disclosure",
    "xss_passive_indicators", "sqli_passive_indicators",
)
REDIRECTS = ("http_to_https_redirect", "redirect_destination_safety")
INDEPENDENT_HTTPS = ("cors_misconfiguration", "public_security_files")
UNAVAILABLE = [
    definition.check_id for definition in CHECK_DEFINITIONS
    if definition.check_id not in (*FOUNDATIONAL, *DNS, *CAPTURES, *PASSIVE, *REDIRECTS, *INDEPENDENT_HTTPS)
]
DNS_REPLAY = [
    case for case, _, _ in load_inputs()
    if case["level"] == "L3" and case["check"] in DNS and "supplemental" in case["evidence"]
]


@pytest.mark.parametrize("check_id", FOUNDATIONAL)
def test_single_response_check_reuses_primary_collector(check_id):
    headers = {"Strict-Transport-Security": "max-age=300", "X-Content-Type-Options": "nosniff"}
    with patch("security_scanner.report._safe_get_response", return_value=(200, headers, None)) as get:
        full = scan_target(URL, include_assessment_v1=True)
        get.reset_mock()
        selected = scan_target(URL, deadline=123, include_assessment_v1=True, check_ids=[check_id])
        get.assert_called_once_with(URL, deadline=123)
    assert selected["findings"] == [row for row in full["findings"] if row["check_id"] == check_id]
    assert selected["assessment_v1"]["results"] == [
        row for row in full["assessment_v1"]["results"] if row["check_id"] == check_id
    ]
    assert selected["summary"]["total"] == selected["assessment_v1"]["summary"]["total"] == 1


def passed(check_id):
    return CheckResult(check_id, "Mail policy", "passed", "info", "high", "Observed",
                       "Scoped policy evidence present", "Retain the policy.")


@pytest.mark.parametrize("check_id", DNS)
def test_dns_only_calls_one_policy_collector_and_no_http(check_id):
    deadline = time.monotonic() + 10
    with (
        patch("security_scanner.report._safe_get_response") as get,
        patch("security_scanner.report.resolve_target_with_status", return_value=(PIN, None)) as resolve,
        patch.multiple("security_scanner.report", **{name: lambda *a, **k: pytest.fail("unexpected DNS collector")
                                                     for name in DNS.values()}),
        patch("security_scanner.report." + DNS[check_id], return_value=passed(check_id)) as evaluate,
    ):
        selected = scan_target(URL, deadline=deadline, check_ids=[check_id], include_assessment_v1=True)
    resolve.assert_called_once_with(URL, deadline=deadline)
    evaluate.assert_called_once_with("fixture.invalid", deadline=deadline)
    get.assert_not_called()
    assert [row["check_id"] for row in selected["findings"]] == [check_id]
    assert selected["summary"]["total"] == selected["assessment_v1"]["summary"]["total"] == 1


@pytest.mark.parametrize("case", DNS_REPLAY, ids=lambda case: case["id"])
def test_selected_dns_matches_integrated_replay_and_queries_only_its_dns_evidence(case):
    full = observe(case)
    supplemental = case["evidence"]["supplemental"]
    with ExitStack() as stack:
        pending = install_report_doubles(stack, supplemental)
        resolver = dns.resolver.Resolver.return_value
        query = stack.enter_context(patch.object(resolver, "resolve", wraps=resolver.resolve))
        get = stack.enter_context(patch("security_scanner.report._safe_get_response"))
        selected = scan_target(URL, resolved_target=PIN, check_ids=[case["check"]], include_assessment_v1=True)
    assert not pending
    assert [f"{call.args[0]}/{call.args[1]}" for call in query.call_args_list] == list(supplemental["dns_answers"])
    get.assert_not_called()
    assert full == {**fields(selected["assessment_v1"]["results"][0]), "legacy": selected["findings"][0]["status"]}


@pytest.mark.parametrize("check_id", CAPTURES)
def test_selected_metadata_only_captures_needed_evidence_and_has_full_parity(check_id):
    headers = {"Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=()",
               "Cache-Control": "no-store"}

    def collect(_url, **captures):
        if "tls_metadata" in captures:
            captures["tls_metadata"].update(
                verified=True, chain_available=True, version="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256",
                not_before="Dec  1 12:00:00 2026 GMT", not_after="Feb  1 12:00:00 2027 GMT",
            )
        if "cookie_evidence_capture" in captures:
            captures["cookie_evidence_capture"].update(available=True, observations=())
        if "access_evidence_capture" in captures:
            captures["access_evidence_capture"].update(available=True, location_values=())
        return 200, headers, None

    with (
        patch("security_scanner.report._safe_get_response", side_effect=collect) as get,
        patch("security_scanner.checks.tls_checks.datetime", FixtureClock),
    ):
        full = scan_target(URL, include_assessment_v1=True, include_expanded_checks=True, authorization_confirmed=True)
        get.reset_mock()
        selected = scan_target(URL, include_assessment_v1=True, check_ids=[check_id])
        assert get.call_count == 1
        assert set(get.call_args.kwargs) == ({CAPTURES[check_id]} if CAPTURES[check_id] else set())
    assert selected["findings"] == [row for row in full["findings"] if row["check_id"] == check_id]
    assert selected["assessment_v1"]["results"] == [
        row for row in full["assessment_v1"]["results"] if row["check_id"] == check_id
    ]


def test_preserves_verified_tls_evidence_when_https_response_times_out():
    def timeout(_url, *, tls_metadata):
        tls_metadata.update(verified=True, chain_available=True)
        return None, {}, "timeout"

    with patch("security_scanner.report._safe_get_response", side_effect=timeout) as get:
        selected = scan_target(URL, include_assessment_v1=True, check_ids=["header_hsts", "tls_certificate_chain"])
    assert get.call_count == 1
    assert [(row["check_id"], row["assessment_state"], row["security_verdict"])
            for row in selected["assessment_v1"]["results"]] == [
        ("header_hsts", "operational_failure", None), ("tls_certificate_chain", "completed", "PASS"),
    ]


@pytest.mark.parametrize("check_id", PASSIVE)
def test_passive_only_uses_the_original_response_and_zero_supplemental_requests(check_id):
    status = 500 if check_id in {"error_information_disclosure", "sqli_passive_indicators"} else 200

    def collect(_url, **captures):
        captures["validated_target_capture"]["target"] = PIN
        captures["disclosure_evidence_capture"].update(
            sample=b"<html><p>Fixture response</p></html>", sample_complete=True,
            media_type="text/html", header_available=True,
        )
        return status, {}, None

    soft_missing = {"status": 404, "sample": b"", "media_type": "unknown", "complete": True, "attempted": True}
    with (
        patch("security_scanner.report._safe_get_response", side_effect=collect) as get,
        patch("security_scanner.report._safe_http_redirect_probe", return_value=None),
        patch("security_scanner.report._safe_cors_preflight", return_value=None),
        patch("dns.resolver.Resolver") as resolver,
        patch("security_scanner.scanner._safe_disclosure_get", return_value=soft_missing) as supplemental,
    ):
        resolver.return_value.resolve.side_effect = dns.resolver.NoAnswer
        full = scan_target(URL, include_assessment_v1=True, include_expanded_checks=True, authorization_confirmed=True)
        assert 0 < supplemental.call_count <= 13
        get.reset_mock()
        supplemental.reset_mock()
        selected = scan_target(URL, include_assessment_v1=True, check_ids=[check_id])
        assert get.call_count == 1
        assert get.call_args.kwargs["disclosure_body_sample"] is (check_id != "server_information_disclosure")
        supplemental.assert_not_called()
    assert selected["assessment_v1"]["results"] == [
        row for row in full["assessment_v1"]["results"] if row["check_id"] == check_id
    ]


@pytest.mark.parametrize("check_id", REDIRECTS)
def test_redirect_policy_schedules_plain_http_and_dns_only_as_required(check_id):
    deadline = time.monotonic() + 10
    destination = URL

    def redirect(target, *, deadline, capture):
        assert target == PIN
        capture.update(status=301, location=destination, request_url="http://fixture.invalid/")

    def get_response(_url, **captures):
        captures["validated_target_capture"]["target"] = PIN
        return None, {}, "timeout"

    with (
        patch("security_scanner.report._safe_get_response", side_effect=get_response) as get,
        patch("security_scanner.report.resolve_target_with_status", return_value=(PIN, None)) as resolve,
        patch("security_scanner.report._safe_http_redirect_probe", side_effect=redirect) as probe,
        patch("security_scanner.report._resolve_redirect_location_addresses", return_value=("93.184.216.34",)) as destination_dns,
        patch("dns.resolver.Resolver") as resolver,
    ):
        resolver.return_value.resolve.side_effect = dns.resolver.NoAnswer
        from unittest.mock import patch as patch_cors
        with patch_cors("security_scanner.report._safe_cors_preflight", return_value="timeout") as cors_probe:
            full = scan_target(URL, include_assessment_v1=True, include_expanded_checks=True, authorization_confirmed=True)
        cors_probe.assert_called_once()
        for collector in (get, probe, destination_dns):
            collector.reset_mock()
        selected = scan_target(URL, deadline=deadline, include_assessment_v1=True, check_ids=[check_id])
        resolve.assert_called_once_with(URL, deadline=deadline)
        get.assert_not_called()
        assert probe.call_count == 1
        assert probe.call_args.kwargs["deadline"] == deadline
        if check_id == "redirect_destination_safety":
            assert destination_dns.call_count == 1
            assert destination_dns.call_args.kwargs["deadline"] == deadline
        else:
            destination_dns.assert_not_called()
    assert selected["assessment_v1"]["results"] == [
        row for row in full["assessment_v1"]["results"] if row["check_id"] == check_id
    ]


def test_cors_preflight_is_independent_of_primary_https_failure():
    deadline = time.monotonic() + 10

    def preflight(target, *, capture, deadline):
        assert target == PIN
        capture.update(status=204, available=True, headers={"access-control-allow-origin": ("https://other.invalid",)})

    with (
        patch("security_scanner.report.resolve_target_with_status", return_value=(PIN, None)) as resolve,
        patch("security_scanner.report._safe_get_response", return_value=(None, {}, "timeout")) as get,
        patch("security_scanner.report._safe_cors_preflight", side_effect=preflight) as cors,
    ):
        standalone = scan_target(URL, deadline=deadline, check_ids=["cors_misconfiguration"], include_assessment_v1=True)
        get.assert_not_called()
        cors.assert_called_once()
        assert cors.call_args.kwargs["deadline"] == deadline
        resolve.assert_called_once_with(URL, deadline=deadline)
        mixed = scan_target(URL, deadline=deadline, check_ids=["cors_misconfiguration", "header_hsts"],
                            include_assessment_v1=True)
    assert get.call_count == 1
    states = {row["check_id"]: row for row in mixed["assessment_v1"]["results"]}
    assert states["header_hsts"]["assessment_state"] == "operational_failure"
    assert states["cors_misconfiguration"] == standalone["assessment_v1"]["results"][0]
    assert states["cors_misconfiguration"]["security_verdict"] == "PASS"


def test_public_security_only_retains_independent_success_and_three_second_path_budget():
    deadline = time.monotonic() + 10

    def read(target, path, **options):
        assert target == PIN
        if path == PUBLIC_SECURITY_PATHS[0]:
            raise RuntimeError("Synthetic read failure")
        return {"status": 200, "media_type": "text/plain"}

    with (
        patch("security_scanner.report.resolve_target_with_status", return_value=(PIN, None)) as resolve,
        patch("security_scanner.report._safe_get_response", return_value=(None, {}, "timeout")) as get,
        patch("security_scanner.scanner._safe_disclosure_get", side_effect=read) as paths,
    ):
        standalone = scan_target(URL, deadline=deadline, check_ids=["public_security_files"],
                                 include_assessment_v1=True)
        get.assert_not_called()
        resolve.assert_called_once_with(URL, deadline=deadline)
        assert [call.args[1] for call in paths.call_args_list] == list(PUBLIC_SECURITY_PATHS)
        assert all(call.kwargs == {"deadline": deadline, "limit": 4096, "timeout_seconds": 3.0}
                   for call in paths.call_args_list)
        mixed = scan_target(URL, deadline=deadline, check_ids=["public_security_files", "header_hsts"],
                            include_assessment_v1=True)
    assert get.call_count == 1
    states = {row["check_id"]: row for row in mixed["assessment_v1"]["results"]}
    assert states["header_hsts"]["assessment_state"] == "operational_failure"
    assert states["public_security_files"] == standalone["assessment_v1"]["results"][0]
    assert states["public_security_files"]["security_verdict"] == "PASS"


def test_mixed_selection_shares_resolution_and_preserves_independent_dns_evidence():
    deadline = time.monotonic() + 10
    with (
        patch("security_scanner.report.resolve_target_with_status", return_value=(PIN, None)) as resolve,
        patch("security_scanner.report._safe_get_response", return_value=(None, {}, "timeout")) as get,
        patch("security_scanner.report.evaluate_spf_domain", return_value=passed("dns_spf")) as spf,
        patch("security_scanner.report.evaluate_dmarc_domain", side_effect=RuntimeError) as dmarc,
        patch("security_scanner.report._collect_disclosure_evidence") as disclosures,
        patch("security_scanner.report._safe_cors_preflight") as cors,
        patch("security_scanner.report._safe_http_redirect_probe") as redirect,
    ):
        selected = scan_target(
            URL, deadline=deadline, include_assessment_v1=True,
            check_ids=["dns_dmarc", "dns_spf", "header_hsts", "dns_spf"],
        )
    resolve.assert_called_once_with(URL, deadline=deadline)
    get.assert_called_once_with(URL, resolved_target=PIN, deadline=deadline)
    spf.assert_called_once_with("fixture.invalid", deadline=deadline)
    dmarc.assert_called_once_with("fixture.invalid", deadline=deadline)
    for collector in (disclosures, cors, redirect):
        collector.assert_not_called()
    assert [(row["check_id"], row["assessment_state"]) for row in selected["assessment_v1"]["results"]] == [
        ("header_hsts", "operational_failure"), ("dns_spf", "completed"), ("dns_dmarc", "operational_failure"),
    ]
    assert selected["assessment_v1"]["summary"]["security_verdicts"]["PASS"] == 1


@pytest.mark.parametrize("selection", [[], "header_hsts", [1], ["unknown"]])
def test_invalid_scope_is_rejected_before_collection(selection):
    with (
        patch("security_scanner.report._safe_get_response") as get,
        patch("security_scanner.report.resolve_target_with_status") as resolve,
        pytest.raises((TypeError, ValueError)),
    ):
        scan_target(URL, check_ids=selection)
    get.assert_not_called()
    resolve.assert_not_called()


def test_dns_selection_revalidates_supplied_pin_before_any_dns_policy_query():
    forged_pin = (urlparse(URL), "fixture.invalid", ["127.0.0.1"])
    with (
        patch("security_scanner.report.evaluate_spf_domain") as query,
        patch("security_scanner.report._safe_get_response") as get,
        patch("security_scanner.report.resolve_target_with_status") as resolver,
    ):
        selected = scan_target(URL, resolved_target=forged_pin, check_ids=["dns_spf"], include_assessment_v1=True)
    query.assert_not_called()
    get.assert_not_called()
    resolver.assert_not_called()
    assert selected["assessment_v1"]["summary"]["assessment_states"]["not_run"] == 1


def test_selected_primary_uses_original_pinned_verified_transport(monkeypatch):
    response = requests.Response()
    response.status_code = 200
    response.headers["Strict-Transport-Security"] = "max-age=300"
    response._content_consumed = True
    calls = []

    def send(session, url, **options):
        calls.append((url, options))
        assert session.get_adapter(url).hostname == "fixture.invalid"
        assert session.trust_env is False
        return response

    monkeypatch.setattr(requests.Session, "get", send)
    selected = scan_target(
        URL, resolved_target=PIN, deadline=time.monotonic() + 10, check_ids=["header_hsts"],
    )
    assert selected["findings"][0]["status"] == "passed"
    assert len(calls) == 1
    assert calls[0][0] == "https://93.184.216.34:443/"
    assert calls[0][1]["verify"] is True
    assert calls[0][1]["allow_redirects"] is False
