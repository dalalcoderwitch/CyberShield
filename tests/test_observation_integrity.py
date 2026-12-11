from unittest.mock import patch

import pytest

from security_scanner.assessment import build_assessment
from security_scanner.checks.context import CheckContext
from security_scanner.checks.evidence import EvidenceCollection
from security_scanner.checks.registry import CHECK_DEFINITIONS
from security_scanner.checks.tls_checks import TLSMetadataEvaluator
from security_scanner.report import scan_target


@pytest.mark.parametrize("factory", [CheckContext, EvidenceCollection])
@pytest.mark.parametrize("key,value", [
    ("version", 1.3),
    ("cipher", ["AES"]),
    ("not_before", True),
    ("not_after", {}),
    ("chain_available", 1),
    ("cipher", "x" * 257),
    ("version", ""),
])
def test_invalid_tls_metadata_is_discarded(factory, key, value):
    kwargs = {"http_status": 200, "tls_metadata": {key: value}}
    if factory is CheckContext:
        kwargs["safe_target_url"] = "https://example.com"
    obj = factory(**kwargs)
    assert key not in obj.tls_metadata


@pytest.mark.parametrize("expiry", [
    "Jan  1 00:00:00 2020 GMT",
    "Jan  1 00:00:00 2030 GMT",
])
def test_contradictory_certificate_dates_are_inconclusive(expiry):
    definition = next(
        item for item in CHECK_DEFINITIONS
        if item.check_id == "tls_certificate_expiry"
    )
    evidence = EvidenceCollection(
        http_status=200,
        tls_verified=True,
        tls_metadata={
            "not_before": "Jan  1 00:00:00 2030 GMT",
            "not_after": expiry,
        },
    )
    result = TLSMetadataEvaluator(definition).evaluate(evidence)
    assert result.status == "not_verified"


@pytest.mark.parametrize("code,media,expected", [
    (200, "text/plain", "PASS"),
    (206, "text/plain", None),
    (200, "text/html", None),
    (206, "unknown", None),
    (404, "text/plain", None),
    (500, "text/plain", None),
    (None, "text/plain", None),
    (200.0, "text/plain", None),
])
def test_public_file_assessment_requires_consistent_evidence(code, media, expected):
    cid = "public_security_files"
    report = build_assessment(
        [{
            "check_id": cid,
            "status": "passed",
            "severity": "info",
            "confidence": "high",
        }],
        headers={},
        http_status=200,
        check_ids=[cid],
        public_file_results=((code, "security", "present", media),),
    )
    assert report["results"][0]["security_verdict"] == expected


@pytest.mark.parametrize("assessment", [True, False])
def test_unknown_selected_finding_cannot_be_hidden(assessment):
    class Result:
        def to_dict(self):
            return {
                "check_id": "unknown_check",
                "status": "passed",
                "severity": "info",
                "confidence": "high",
            }

    with (
        patch(
            "security_scanner.report._safe_get_response",
            return_value=(200, {}, None),
        ),
        patch(
            "security_scanner.report.evaluate_selected_response_policy",
            return_value=[Result()],
        ),
    ):
        with pytest.raises(ValueError, match="Unregistered"):
            scan_target(
                "https://fixture.invalid/",
                check_ids=["header_hsts"],
                include_assessment_v1=assessment,
            )


@pytest.mark.parametrize("headers", [
    {"access-control-allow-origin": ("https://other.invalid",)},
    {"access-control-allow-origin": ("*",)},
    {"access-control-allow-origin": ("*", "https://other.invalid")},
    {},
])
def test_cors_full_selected_parity(headers):
    import time
    from urllib.parse import urlsplit
    import dns.resolver

    url = "https://fixture.invalid/"
    pin = (urlsplit(url), "fixture.invalid", ["93.184.216.34"])
    deadline = time.monotonic() + 30
    cid = "cors_misconfiguration"

    def primary(_url, **captures):
        if captures.get("validated_target_capture") is not None:
            captures["validated_target_capture"]["target"] = pin
        return 200, {}, None

    def preflight(target, *, capture, deadline):
        assert target == pin
        capture.update(
            status=204,
            available=True,
            headers=headers,
        )

    missing = {
        "status": 404,
        "sample": b"",
        "media_type": "unknown",
        "complete": True,
        "attempted": True,
        "error": None,
    }

    with (
        patch("security_scanner.report._safe_get_response", side_effect=primary) as get,
        patch("security_scanner.report.resolve_target_with_status", return_value=(pin, None)),
        patch("security_scanner.report._safe_http_redirect_probe", return_value=None),
        patch("security_scanner.report._safe_cors_preflight", side_effect=preflight) as cors,
        patch("security_scanner.scanner._safe_disclosure_get", return_value=missing),
        patch("dns.resolver.Resolver") as resolver,
    ):
        resolver.return_value.resolve.side_effect = dns.resolver.NoAnswer

        full = scan_target(
            url, deadline=deadline,
            include_expanded_checks=True,
            authorization_confirmed=True,
            include_assessment_v1=True,
        )

        cors.assert_called_once()
        assert cors.call_args.kwargs["deadline"] == deadline

        cors.reset_mock()
        get.reset_mock()

        selected = scan_target(
            url, deadline=deadline,
            check_ids=[cid],
            include_assessment_v1=True,
        )

        get.assert_not_called()
        cors.assert_called_once()
        assert cors.call_args.kwargs["deadline"] == deadline

    assert selected["findings"] == [
        item for item in full["findings"]
        if item["check_id"] == cid
    ]
    assert selected["assessment_v1"]["results"] == [
        item for item in full["assessment_v1"]["results"]
        if item["check_id"] == cid
    ]


@pytest.mark.parametrize("status", [200, 500])
def test_primary_sample_receives_scan_deadline(status):
    import time
    from unittest.mock import MagicMock
    from urllib.parse import urlparse
    from security_scanner import scanner

    url = "https://example.com/"
    pin = (urlparse(url), "example.com", ["93.184.216.34"])
    deadline = time.monotonic() + 30

    response = MagicMock()
    response.status_code = status
    response.headers = {"Content-Type": "text/html"}

    capture = {}

    with (
        patch.object(scanner.requests, "Session") as session,
        patch.object(
            scanner, "_collect_selected_response_headers",
            return_value=(True, {"content-type": ("text/html",)}),
        ),
        patch.object(
            scanner, "_read_bounded_identity_sample",
            return_value=(b"<html></html>", True),
        ) as reader,
    ):
        session.return_value.get.return_value = response

        with (
            patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS lookup")),
            patch("socket.socket.connect", side_effect=AssertionError("Unexpected network connection")),
        ):
            result = scanner._safe_get_response(
                url,
                resolved_target=pin,
                deadline=deadline,
                disclosure_evidence_capture=capture,
            )

        assert result[2] is None, result
        assert result[0] == status, result
        session.return_value.get.assert_called_once()
        assert capture.get("sample_complete") is True
        reader.assert_called_once()
        assert reader.call_args.args[0] is response
        assert reader.call_args.kwargs["deadline"] == deadline
