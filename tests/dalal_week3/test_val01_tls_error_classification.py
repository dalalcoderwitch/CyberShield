
import ssl

import requests

from security_scanner import scanner as s


def run_with_exception(monkeypatch, exception):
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
            assert kwargs["verify"] is True
            assert kwargs["allow_redirects"] is False
            assert self.trust_env is False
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


def test_verified_certificate_rejection_is_tls(monkeypatch):
    underlying = ssl.SSLCertVerificationError(
        1, "certificate verify failed"
    )
    exception = requests.exceptions.SSLError(underlying)

    assert run_with_exception(monkeypatch, exception) == "tls"


def test_wrong_tls_version_is_operational_error(monkeypatch):
    exception = requests.exceptions.SSLError(
        "[SSL: WRONG_VERSION_NUMBER] wrong version number"
    )

    assert run_with_exception(
        monkeypatch, exception
    ) == "connection"


def test_generic_handshake_failure_is_operational_error(monkeypatch):
    exception = requests.exceptions.SSLError(
        "[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] handshake failure"
    )

    assert run_with_exception(
        monkeypatch, exception
    ) == "connection"
