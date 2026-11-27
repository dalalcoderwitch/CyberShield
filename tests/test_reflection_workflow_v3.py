from urllib.parse import parse_qs, urlsplit

import pytest

from security_scanner.checks.reflection_workflow import (
    assess_reflection_candidate,
)

BASE = "https://example.test/"
HTML = (
    b"<form action='/search' method='get'>"
    b"<input name='q' value='PRIVATE_VALUE'>"
    b"</form>"
)


def run(html=HTML, sender=None, **overrides):
    options = dict(
        base_url=BASE,
        approved_origin=BASE,
        authorization_confirmed=True,
        sender=sender,
    )
    options.update(overrides)
    return assess_reflection_candidate(html, **options)


def test_single_candidate_runs_one_probe():
    calls = []

    def sender(url, *, disclosure_evidence_capture):
        calls.append(url)
        marker = parse_qs(urlsplit(url).query)["q"][0]

        disclosure_evidence_capture.update(
            sample=f"<p>{marker}</p>".encode("ascii"),
            sample_complete=True,
            media_type="text/html",
        )
        return 200, {}, None

    result = run(sender=sender)

    assert len(calls) == 1
    assert result.state == "reflected"
    assert result.contexts == ("html_text",)
    assert result.candidate_source == "get_form"
    assert "PRIVATE_VALUE" not in calls[0]
    assert "CSCAN_" not in repr(result)


def test_no_candidate_never_calls_sender():
    calls = []

    def sender(*args, **kwargs):
        calls.append(1)
        raise AssertionError("Sender must not run")

    result = run(b"<p>Nothing</p>", sender=sender)

    assert result.state == "no_candidate"
    assert calls == []


def test_multiple_candidates_require_selection():
    calls = []

    def sender(*args, **kwargs):
        calls.append(1)
        raise AssertionError("Sender must not run")

    html = (
        b"<a href='/search?q=one'>One</a>"
        b"<a href='/find?term=two'>Two</a>"
    )

    result = run(html, sender=sender)

    assert result.state == "requires_selection"
    assert calls == []


def test_authorization_required():
    with pytest.raises(PermissionError):
        run(
            sender=lambda *args, **kwargs: None,
            authorization_confirmed=False,
        )


def test_unapproved_origin_blocked():
    with pytest.raises(PermissionError):
        run(
            sender=lambda *args, **kwargs: None,
            approved_origin="https://different.test/",
        )


@pytest.mark.parametrize("origin", [
    "http://example.test/",
    "https://example.test/some/path",
    "https://example.test/?x=1",
    "https://user:secret@example.test/",
])
def test_invalid_approved_origin_blocked(origin):
    with pytest.raises(ValueError):
        run(
            sender=lambda *args, **kwargs: None,
            approved_origin=origin,
        )


def test_sender_required():
    with pytest.raises(ValueError):
        run(sender=None)


def test_incomplete_response_no_request():
    calls = []

    result = run(
        sender=lambda *args, **kwargs: calls.append(1),
        complete=False,
    )

    assert result.state == "inconclusive"
    assert calls == []


def test_post_form_no_request():
    html = (
        b"<form method='post' action='/search'>"
        b"<input name='q'></form>"
    )
    calls = []

    result = run(
        html,
        sender=lambda *args, **kwargs: calls.append(1),
    )

    assert result.state == "no_candidate"
    assert calls == []


def test_tls_failure_inconclusive():
    calls = []

    def sender(url, *, disclosure_evidence_capture):
        calls.append(1)
        return None, {}, "tls"

    result = run(sender=sender)

    assert result.state == "inconclusive"
    assert len(calls) == 1


def test_no_reflection_is_not_xss_safety_proof():
    def sender(url, *, disclosure_evidence_capture):
        disclosure_evidence_capture.update(
            sample=b"<p>Welcome</p>",
            sample_complete=True,
            media_type="text/html",
        )
        return 200, {}, None

    result = run(sender=sender)

    assert result.state == "not_reflected"
    assert result.contexts == ()
