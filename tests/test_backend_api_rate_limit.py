"""Focused Backend API rate-limit boundary regressions."""

import backend.app as api_module


def test_rate_limit_rejects_sixth_request_before_dns_or_scanner(monkeypatch):
    """The per-source limit must reject excess requests before any DNS work."""
    app = api_module.create_app()
    client = app.test_client()
    calls = {"resolve": 0, "scan": 0}

    def fake_resolve(url, deadline=None):
        calls["resolve"] += 1
        return object()

    def fake_scan(url, resolved_target=None, deadline=None):
        calls["scan"] += 1
        return {"status": "completed"}

    monkeypatch.setattr(api_module, "resolve_target", fake_resolve)
    monkeypatch.setattr(api_module, "scan_target", fake_scan)

    payload = {
        "target_url": "https://example.com",
        "authorization_confirmed": True,
    }
    request_options = {"environ_overrides": {"REMOTE_ADDR": "198.51.100.240"}}

    for _ in range(api_module._SCAN_RATE_LIMIT_REQUESTS):
        response = client.post("/api/v1/scan", json=payload, **request_options)
        assert response.status_code == 200

    assert calls == {"resolve": api_module._SCAN_RATE_LIMIT_REQUESTS,
                     "scan": api_module._SCAN_RATE_LIMIT_REQUESTS}

    rejected = client.post("/api/v1/scan", json=payload, **request_options)

    assert rejected.status_code == 429
    assert rejected.get_json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    # The rejected request must not consume DNS, scanner, or network resources.
    assert calls == {"resolve": api_module._SCAN_RATE_LIMIT_REQUESTS,
                     "scan": api_module._SCAN_RATE_LIMIT_REQUESTS}
