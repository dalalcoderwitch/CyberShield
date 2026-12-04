
import ssl

import requests
from urllib3.exceptions import MaxRetryError
from urllib3.exceptions import SSLError as Urllib3SSLError

from security_scanner import scanner as s


def classify(monkeypatch, exception):
    parsed = s.urlparse("https://example.com/")
    resolved = (
        parsed,
        "example.com",
        ["93.184.216.34"],
    )

    state = {"closed": False}

    class FakeSession:
        def __init__(self):
            self.trust_env = True

        def mount(self, prefix, adapter):
            state["adapter"] = adapter

        def get(self, url, **kwargs):
            assert self.trust_env is False
            assert kwargs["verify"] is True
            assert kwargs["allow_redirects"] is False
            raise exception

        def close(self):
            state["closed"] = True

    monkeypatch.setattr(s.requests, "Session", FakeSession)

    status, headers, error = s._safe_get_response(
        "https://example.com/",
        resolved_target=resolved,
    )

    assert status is None
    assert headers == {}
    assert state["closed"] is True

    return error


def test_nested_certificate_verification_failure(monkeypatch):
    certificate_error = ssl.SSLCertVerificationError(
        1, "certificate verify failed"
    )

    wrapped = MaxRetryError(
        None,
        "/",
        reason=Urllib3SSLError(certificate_error),
    )

    exception = requests.exceptions.SSLError(wrapped)

    assert classify(monkeypatch, exception) == "tls"


def test_nested_generic_handshake_failure(monkeypatch):
    wrapped = MaxRetryError(
        None,
        "/",
        reason=Urllib3SSLError(
            ssl.SSLError("handshake failure")
        ),
    )

    exception = requests.exceptions.SSLError(wrapped)

    assert classify(monkeypatch, exception) == "connection"


def test_certificate_message_without_typed_proof(monkeypatch):
    exception = requests.exceptions.SSLError(
        "certificate verify failed"
    )

    assert classify(monkeypatch, exception) == "connection"


def test_certificate_failure_in_cause_chain(monkeypatch):
    certificate_error = ssl.SSLCertVerificationError(
        1, "certificate verify failed"
    )

    exception = requests.exceptions.SSLError(
        "wrapped transport exception"
    )
    exception.__cause__ = certificate_error

    assert classify(monkeypatch, exception) == "tls"
