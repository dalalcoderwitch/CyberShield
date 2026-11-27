from urllib.parse import urlsplit

import pytest

from security_scanner import scanner
from security_scanner.checks.disclosure_evidence import DisclosureEvidence


def collect(monkeypatch, html, status=200, complete=True):
    calls = []

    def fake_probe(*args, **kwargs):
        calls.append(1)
        return {
            "status": 404,
            "media_type": "text/plain",
            "sample": b"",
            "complete": True,
            "error": None,
            "attempted": True,
        }

    monkeypatch.setattr(scanner, "_safe_disclosure_get", fake_probe)

    target = (
        urlsplit("https://example.test/search"),
        "example.test",
        ("203.0.113.10",),
    )

    capture = {
        "sample": html,
        "sample_complete": complete,
        "media_type": "text/html",
    }

    result = scanner._collect_disclosure_evidence(
        target, status, capture
    )

    return result, calls, capture


def test_integrated_input_inventory(monkeypatch):
    html = (
        b"<form method='get' action='/search'>"
        b"<input name='q' value='PRIVATE_VALUE_123'>"
        b"</form>"
    )

    evidence, calls, capture = collect(monkeypatch, html)

    assert evidence.input_surface.state == "observed"
    assert evidence.input_surface.get_forms == 1
    assert evidence.input_surface.named_controls == 1
    assert "PRIVATE_VALUE_123" not in repr(evidence)
    assert evidence.request_count <= 13
    assert len(calls) <= 13
    assert capture == {}


def test_incomplete_html_remains_inconclusive(monkeypatch):
    html = b"<form><input name='q'></form>"

    evidence, _, _ = collect(
        monkeypatch, html, complete=False
    )

    assert evidence.input_surface.state == "inconclusive"


def test_invalid_input_evidence_rejected():
    with pytest.raises(TypeError):
        DisclosureEvidence(input_surface={"get_forms": 1})
