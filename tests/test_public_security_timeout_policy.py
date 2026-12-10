from urllib.parse import urlsplit

import security_scanner.scanner as scanner
from security_scanner.checks.disclosure_evidence import (
    DIRECTORY_PATHS,
    PUBLIC_SECURITY_PATHS,
    SENSITIVE_PATHS,
)


def _collect_recorded_timeouts(monkeypatch):
    calls = []

    def fake_get(target, path, **kwargs):
        calls.append((path, kwargs["timeout_seconds"]))
        return {
            "status": 404,
            "media_type": "text/html",
            "sample": b"",
            "complete": False,
            "error": None,
            "attempted": True,
        }

    monkeypatch.setattr(scanner, "_safe_disclosure_get", fake_get)

    target = (
        urlsplit("https://example.com/"),
        "example.com",
        ("93.184.216.34",),
    )

    evidence = scanner._collect_disclosure_evidence(
        target,
        original_status=None,
        original_capture={},
    )

    expected_count = (
        len(SENSITIVE_PATHS)
        + len(DIRECTORY_PATHS)
        + len(PUBLIC_SECURITY_PATHS)
    )
    assert len(calls) == expected_count
    assert evidence.request_count == expected_count
    return calls


def test_public_security_paths_receive_three_second_timeout(monkeypatch):
    calls = _collect_recorded_timeouts(monkeypatch)
    public = [(path, timeout) for path, timeout in calls
              if path in PUBLIC_SECURITY_PATHS]

    assert {path for path, _ in public} == set(PUBLIC_SECURITY_PATHS)
    assert all(timeout == 3.0 for _, timeout in public)


def test_other_disclosure_paths_keep_two_second_timeout(monkeypatch):
    calls = _collect_recorded_timeouts(monkeypatch)
    other = [(path, timeout) for path, timeout in calls
             if path not in PUBLIC_SECURITY_PATHS]

    assert other
    assert all(timeout == 2.0 for _, timeout in other)
