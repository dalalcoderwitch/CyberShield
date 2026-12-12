"""Focused Backend API rate-limit boundary regressions."""

import backend.app as api_module


def _patch_successful_scan(monkeypatch, calls):
    def fake_resolve(url, deadline=None):
        calls["resolve"] += 1
        return object()

    def fake_scan(url, resolved_target=None, deadline=None):
        calls["scan"] += 1
        return {"status": "completed"}

    monkeypatch.setattr(api_module, "resolve_target", fake_resolve)
    monkeypatch.setattr(api_module, "scan_target", fake_scan)


def _post_scan(client, source):
    return client.post(
        "/api/v1/scan",
        json={
            "target_url": "https://example.com",
            "authorization_confirmed": True,
        },
        environ_overrides={"REMOTE_ADDR": source},
    )


def test_rate_limit_rejects_sixth_request_before_dns_or_scanner(monkeypatch):
    """The per-source limit must reject excess requests before any DNS work."""
    app = api_module.create_app()
    client = app.test_client()
    calls = {"resolve": 0, "scan": 0}
    _patch_successful_scan(monkeypatch, calls)

    for _ in range(api_module._SCAN_RATE_LIMIT_REQUESTS):
        response = _post_scan(client, "198.51.100.240")
        assert response.status_code == 200

    expected_calls = {
        "resolve": api_module._SCAN_RATE_LIMIT_REQUESTS,
        "scan": api_module._SCAN_RATE_LIMIT_REQUESTS,
    }
    assert calls == expected_calls

    rejected = _post_scan(client, "198.51.100.240")

    assert rejected.status_code == 429
    assert rejected.get_json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    # The rejected request must not consume DNS, scanner, or network resources.
    assert calls == expected_calls


def test_rate_limit_isolated_by_source_and_expires_after_window(monkeypatch):
    """A different source has its own quota, and old entries expire."""
    app = api_module.create_app()
    client = app.test_client()
    calls = {"resolve": 0, "scan": 0}
    _patch_successful_scan(monkeypatch, calls)

    clock = {"now": 1000.0}
    monkeypatch.setattr(
        api_module.time,
        "monotonic",
        lambda: clock["now"],
    )

    for _ in range(api_module._SCAN_RATE_LIMIT_REQUESTS):
        assert _post_scan(client, "198.51.100.10").status_code == 200

    # A separate source must not inherit the first source's exhausted quota.
    assert _post_scan(client, "198.51.100.11").status_code == 200
    assert _post_scan(client, "198.51.100.10").status_code == 429

    clock["now"] += api_module._SCAN_RATE_LIMIT_WINDOW_SECONDS + 0.1
    assert _post_scan(client, "198.51.100.10").status_code == 200

    assert calls == {
        "resolve": api_module._SCAN_RATE_LIMIT_REQUESTS + 2,
        "scan": api_module._SCAN_RATE_LIMIT_REQUESTS + 2,
    }


def test_rate_limit_bounds_sources_and_reclaims_expired_entries(monkeypatch):
    """A full source table rejects new sources until stale entries expire."""
    monkeypatch.setattr(api_module, "_SCAN_RATE_LIMIT_MAX_SOURCES", 2)
    app = api_module.create_app()
    client = app.test_client()
    calls = {"resolve": 0, "scan": 0}
    _patch_successful_scan(monkeypatch, calls)

    clock = {"now": 2000.0}
    monkeypatch.setattr(
        api_module.time,
        "monotonic",
        lambda: clock["now"],
    )

    assert _post_scan(client, "198.51.100.20").status_code == 200
    assert _post_scan(client, "198.51.100.21").status_code == 200

    rejected = _post_scan(client, "198.51.100.22")
    assert rejected.status_code == 429
    assert rejected.get_json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    assert calls == {"resolve": 2, "scan": 2}

    # Expired source entries are removed before deciding whether the table is full.
    clock["now"] += api_module._SCAN_RATE_LIMIT_WINDOW_SECONDS + 0.1
    assert _post_scan(client, "198.51.100.22").status_code == 200
    assert calls == {"resolve": 3, "scan": 3}
