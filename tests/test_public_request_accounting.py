from unittest.mock import patch

import pytest

from security_scanner import scanner


def observation(status=200, attempted=True):
    return {
        "status": status,
        "media_type": "text/plain",
        "sample": b"synthetic fixture",
        "complete": status == 200,
        "attempted": attempted,
        "error": None,
    }


@pytest.mark.parametrize("flags", [
    (True, True, True),
    (True, True, False),
    (True, False, False),
    (False, False, False),
    (True, False, True),
])
def test_count_only_attempted_requests(flags):
    accounting = {}

    with patch.object(
        scanner, "_record_disclosure_read",
        side_effect=[observation(attempted=flag) for flag in flags],
    ):
        results = scanner._collect_public_security_files(
            object(), accounting=accounting,
        )

    assert len(results) == 3
    assert accounting["request_count"] == sum(flags)


def test_expired_deadline_counts_zero():
    accounting = {}

    with (
        patch.object(scanner.time, "monotonic", return_value=10.0),
        patch.object(scanner, "_safe_disclosure_get") as sender,
    ):
        results = scanner._collect_public_security_files(
            object(), deadline=9.0, accounting=accounting,
        )

    sender.assert_not_called()
    assert accounting["request_count"] == 0
    assert all(row[2] == "unknown" for row in results)


def test_missing_target_resets_accounting():
    accounting = {"request_count": 99}

    assert scanner._collect_public_security_files(
        None, accounting=accounting,
    ) == ()

    assert accounting["request_count"] == 0


@pytest.mark.parametrize("status,state", [
    (200, "present"),
    (206, "unknown"),
    (404, "not_found"),
    (410, "not_found"),
    (403, "unknown"),
    (None, "unknown"),
])
def test_public_file_state(status, state):
    results = tuple(scanner._public_security_results(
        lambda *args, **kwargs: observation(status)
    ))

    assert len(results) == 3
    assert all(row[2] == state for row in results)


def test_legacy_return_contract_preserved():
    with patch.object(
        scanner, "_record_disclosure_read",
        return_value=observation(),
    ):
        results = scanner._collect_public_security_files(object())

    assert type(results) is tuple
    assert len(results) == 3
