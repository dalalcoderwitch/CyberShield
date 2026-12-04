import socket
import ssl
import time
from threading import Event, Thread

import pytest
import requests
from urllib3.exceptions import MaxRetryError, NewConnectionError, ReadTimeoutError
from urllib3.util import connection

from security_scanner import scanner
from security_scanner.report import scan_target


URL = "https://example.com/val01"
TARGET = (scanner.urlparse(URL), "example.com", ["93.184.216.34"])


def https_finding(report):
    return next(item for item in report["findings"] if item["check_id"] == "https_connection")


def test_redirect_headers_return_without_reading_body(monkeypatch):
    closed = []

    class RedirectBody:
        def stream(self, *args, **kwargs):
            pytest.fail("Requests tried to consume the redirect body")

        def close(self):
            closed.append("body")

        def release_conn(self):
            closed.append("connection")

    def send(adapter, request, **kwargs):
        assert request.url == "https://93.184.216.34:443/val01"
        assert request.headers["Host"] == "example.com"
        assert adapter.hostname == "example.com"
        assert adapter.max_retries.total == 0
        assert kwargs["verify"] is True
        assert kwargs["stream"] is True
        assert not kwargs["proxies"]
        response = requests.Response()
        response.status_code = 302
        response.url = request.url
        response.headers["Location"] = "https://127.0.0.1/"
        response.raw = RedirectBody()
        return response

    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setattr(scanner.PinnedIPAdapter, "send", send)
    assert scanner._safe_get_response(URL, resolved_target=TARGET) == (
        302, {"Location": "https://127.0.0.1/"}, None,
    )
    assert closed == ["body", "connection"]


def test_late_http_headers_cannot_pass(monkeypatch):
    now = [10.0]
    closed = []
    monkeypatch.setattr(scanner.time, "monotonic", lambda: now[0])

    def get(session, url, **kwargs):
        assert kwargs["timeout"].total == 1.0
        now[0] = 11.01
        response = requests.Response()
        response.status_code = 200
        response.close = lambda: closed.append("response")
        return response

    monkeypatch.setattr(requests.Session, "get", get)
    monkeypatch.setattr(requests.Session, "close", lambda session: closed.append("session"))
    report = scan_target(URL, resolved_target=TARGET, deadline=11.0)
    assert report["http_status"] is None
    assert https_finding(report)["status"] == "error"
    assert https_finding(report)["evidence"].endswith("timeout.")
    assert closed == ["response", "session"]


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        (ReadTimeoutError(None, "/", "read deadline exceeded"), "timeout"),
        (TimeoutError("socket timed out"), "timeout"),
        (NewConnectionError(None, "connection refused"), "connection"),
        (ConnectionResetError(10054, "connection reset"), "connection"),
        (ssl.SSLError("peer alert: certificate verify failed"), "connection"),
    ],
)
def test_wrapped_operational_errors_reach_report(monkeypatch, reason, expected):
    def send(adapter, request, **kwargs):
        raise requests.exceptions.ConnectionError(
            MaxRetryError(None, request.path_url, reason=reason)
        )

    monkeypatch.setattr(scanner.PinnedIPAdapter, "send", send)
    report = scan_target(URL, resolved_target=TARGET)
    finding = https_finding(report)
    assert report["http_status"] is None
    assert finding["status"] == "error"
    assert finding["severity"] == "info"
    assert finding["evidence"].endswith(expected + ".")


def test_suppressed_certificate_context_is_not_causal():
    error = requests.exceptions.SSLError("handshake failed")
    error.__context__ = ssl.SSLCertVerificationError(1, "previous certificate error")
    error.__suppress_context__ = True
    assert not scanner._is_certificate_verification_error(error)


@pytest.mark.parametrize(
    ("exception", "expected"),
    [(socket.timeout("connect"), "timeout"), (ConnectionResetError(10054, "reset"), "connection")],
)
def test_real_adapter_wraps_socket_errors(monkeypatch, exception, expected):
    attempts = []

    def fail(address, timeout, **kwargs):
        attempts.append((address, timeout))
        raise exception

    monkeypatch.setattr(connection, "create_connection", fail)
    report = scan_target(URL, resolved_target=TARGET)
    assert attempts == [(("93.184.216.34", 443), 3)]
    assert report["http_status"] is None
    assert https_finding(report)["status"] == "error"
    assert https_finding(report)["evidence"].endswith(expected + ".")


def test_dns_failure_has_no_http_attempt(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "no address")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(requests.Session, "get", lambda *args, **kwargs: pytest.fail("unexpected GET"))
    report = scan_target(URL, deadline=time.monotonic() + 2)
    assert report["http_status"] is None
    assert https_finding(report)["status"] == "error"
    assert https_finding(report)["evidence"].endswith("dns_error.")


@pytest.mark.parametrize("tcp_seconds", [2.5, 3.0])
def test_tls_handshake_shares_the_tcp_connect_budget(monkeypatch, tcp_seconds):
    now = [10.0]
    actions = []

    class ConnectedSocket:
        def settimeout(self, timeout):
            actions.append(timeout)

        def close(self):
            actions.append("closed")

    def connect(connection):
        now[0] += tcp_seconds
        return ConnectedSocket()

    monkeypatch.setattr(scanner.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(scanner.HTTPSConnection, "_new_conn", connect)
    pinned = scanner._MetadataHTTPSConnection("93.184.216.34", timeout=3)
    pinned._tls_metadata_destination = {}
    if tcp_seconds == 3:
        with pytest.raises(TimeoutError):
            pinned._new_conn()
        assert actions == ["closed"]
    else:
        assert isinstance(pinned._new_conn(), ConnectedSocket)
        assert actions == [0.5]


@pytest.mark.parametrize("wrong_version", [False, True])
def test_real_tcp_connection_without_verified_tls(monkeypatch, wrong_version):
    hello_received = Event()
    release_server = Event()
    metadata = {}
    create_connection = connection.create_connection

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(3)
        port = listener.getsockname()[1]

        def serve():
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(2)
                if peer.recv(4096).startswith(b"\x16"):
                    hello_received.set()
                if wrong_version:
                    peer.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                release_server.wait(timeout=3)

        def route(address, *args, **kwargs):
            assert address == ("93.184.216.34", 443)
            return create_connection(("127.0.0.1", port), *args, **kwargs)

        monkeypatch.setattr(connection, "create_connection", route)
        worker = Thread(target=serve, daemon=True)
        worker.start()
        try:
            status, headers, error = scanner._safe_get_response(
                URL, resolved_target=TARGET, deadline=time.monotonic() + 1, tls_metadata=metadata
            )
        finally:
            release_server.set()
            worker.join(timeout=4)

    assert hello_received.is_set()
    assert not worker.is_alive()
    assert (status, headers, error) == (None, {}, "connection" if wrong_version else "timeout")
    assert metadata == {}


def test_deadline_expired_before_tcp_connect(monkeypatch):
    def unexpected_connect(*args, **kwargs):
        pytest.fail("TCP connect started after the deadline")

    monkeypatch.setattr(connection, "create_connection", unexpected_connect)
    monkeypatch.setattr(scanner.time, "monotonic", lambda: 11.0)
    pinned = scanner._MetadataHTTPSConnection("93.184.216.34", timeout=3)
    pinned._scan_deadline = 11.0
    pinned._tls_metadata_destination = {}
    with pytest.raises(TimeoutError):
        pinned._new_conn()


@pytest.mark.parametrize(
    ("deadline", "expected"),
    [(20.0, []), (10.5, [0.5, 5.0])],
)
def test_socket_deadline_caps_but_never_extends_inactivity_timeout(monkeypatch, deadline, expected):
    changes = []

    class Socket:
        def gettimeout(self):
            return 5.0

        def settimeout(self, timeout):
            changes.append(timeout)

    monkeypatch.setattr(scanner.time, "monotonic", lambda: 10.0)
    with pytest.raises(ConnectionResetError):
        with scanner._socket_deadline(Socket(), deadline):
            raise ConnectionResetError
    assert changes == expected
