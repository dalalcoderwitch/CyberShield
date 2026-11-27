from urllib.parse import parse_qs, urlsplit

import pytest

from security_scanner.checks.active_reflection_probe import (
    build_reflection_url,
    run_reflection_probe,
)


MARKER = "CSCAN_ABC123DEF456"
URL = "https://example.test/search?q=test"


def test_builds_one_query_marker():
    result = build_reflection_url(URL, MARKER)
    assert result == f"https://example.test/search?q={MARKER}"


@pytest.mark.parametrize("url", [
    "http://example.test/search?q=test",
    "https://example.test/delete?q=test",
    "https://example.test/search?q=x&token=y",
    "https://example.test/search?password=test",
    "https://user:pass@example.test/search?q=test",
    "https://example.test:8443/search?q=test",
    "https://example.test/search?q=test#fragment",
])
def test_rejects_urls_outside_policy(url):
    with pytest.raises(ValueError):
        build_reflection_url(url, MARKER)


def test_requires_explicit_authorization():
    calls = []

    def fake_sender(*args, **kwargs):
        calls.append(1)
        raise AssertionError("Network must not be called")

    with pytest.raises(PermissionError):
        run_reflection_probe(URL, sender=fake_sender)

    assert calls == []


def test_reflection_detected_with_one_request():
    calls = []

    def fake_sender(url, *, disclosure_evidence_capture):
        calls.append(url)
        marker = parse_qs(urlsplit(url).query)["q"][0]

        disclosure_evidence_capture.update(
            sample=f"<p>{marker}</p>".encode("ascii"),
            sample_complete=True,
            media_type="text/html",
        )
        return 200, {}, None

    result = run_reflection_probe(
        URL,
        authorization_confirmed=True,
        sender=fake_sender,
    )

    assert len(calls) == 1
    assert result.state == "reflected"
    assert result.contexts == ("html_text",)
    assert "CSCAN_" not in repr(result)


def test_no_reflection_is_not_a_security_pass():
    def fake_sender(url, *, disclosure_evidence_capture):
        disclosure_evidence_capture.update(
            sample=b"<p>Welcome</p>",
            sample_complete=True,
            media_type="text/html",
        )
        return 200, {}, None

    result = run_reflection_probe(
        URL,
        authorization_confirmed=True,
        sender=fake_sender,
    )

    assert result.state == "not_reflected"


def test_connection_failure_is_inconclusive():
    def fake_sender(url, *, disclosure_evidence_capture):
        return None, {}, "tls"

    result = run_reflection_probe(
        URL,
        authorization_confirmed=True,
        sender=fake_sender,
    )

    assert result.state == "inconclusive"


def test_incomplete_html_is_inconclusive():
    def fake_sender(url, *, disclosure_evidence_capture):
        disclosure_evidence_capture.update(
            sample=b"<p>Incomplete</p>",
            sample_complete=False,
            media_type="text/html",
        )
        return 200, {}, None

    result = run_reflection_probe(
        URL,
        authorization_confirmed=True,
        sender=fake_sender,
    )

    assert result.state == "inconclusive"
