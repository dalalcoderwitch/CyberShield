import json
import logging
from unittest.mock import patch

import pytest

from security_scanner.checks.disclosure_diagnostics import (
    DisclosureDiagnostics,
    MAX_EVENTS,
)

LOGGER = "security_scanner.disclosure_diagnostics"


def test_only_approved_fields_are_logged(caplog):
    diagnostic = DisclosureDiagnostics()

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        assert diagnostic.record("public_security_files", {
            "status": 200,
            "attempted": True,
            "complete": True,
            "error": None,
            "url": "https://example.com/?token=SECRET_TOKEN",
            "sample": b"SECRET_BODY",
            "headers": {"Authorization": "SECRET_AUTH"},
            "path": "/SECRET_PATH",
        })

    assert len(caplog.records) == 1
    event = json.loads(caplog.records[0].getMessage())

    assert set(event) == {
        "schema_version", "group", "sequence",
        "http_status", "error", "attempted", "complete",
    }
    assert event["http_status"] == 200
    assert event["sequence"] == 1
    assert "SECRET" not in caplog.text


@pytest.mark.parametrize("group", [
    None, 1, [], {}, "SECRET_GROUP", "",
])
def test_invalid_group_is_rejected(group):
    diagnostic = DisclosureDiagnostics()
    assert diagnostic.record(group, {}) is False
    assert diagnostic.event_count == 0


@pytest.mark.parametrize("status", [
    True, 200.0, "200", 99, 600, {}, [],
])
def test_invalid_status_is_not_logged_as_http(status, caplog):
    diagnostic = DisclosureDiagnostics()

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        diagnostic.record("source_maps", {"status": status})

    event = json.loads(caplog.records[0].getMessage())
    assert event["http_status"] is None


@pytest.mark.parametrize("error", [
    "SECRET_ERROR", {}, [], 1, True,
])
def test_unknown_error_is_redacted(error, caplog):
    diagnostic = DisclosureDiagnostics()

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        diagnostic.record("directory_listing", {"error": error})

    event = json.loads(caplog.records[0].getMessage())
    assert event["error"] == "unknown"
    assert "SECRET" not in caplog.text


@pytest.mark.parametrize("value", [1, "true", [], {}])
def test_boolean_fields_require_exact_types(value, caplog):
    diagnostic = DisclosureDiagnostics()

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        diagnostic.record("sensitive_files", {
            "attempted": value,
            "complete": value,
        })

    event = json.loads(caplog.records[0].getMessage())
    assert event["attempted"] is None
    assert event["complete"] is None


def test_event_budget_is_bounded(caplog):
    diagnostic = DisclosureDiagnostics()

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        for _ in range(MAX_EVENTS + 20):
            diagnostic.record("source_maps", {"status": 404})

    assert diagnostic.event_count == MAX_EVENTS
    assert len(caplog.records) == MAX_EVENTS

    assert [
        json.loads(record.getMessage())["sequence"]
        for record in caplog.records
    ] == list(range(1, MAX_EVENTS + 1))


def test_logger_failure_does_not_escape():
    diagnostic = DisclosureDiagnostics()

    with patch(
        "security_scanner.checks.disclosure_diagnostics._LOGGER.debug",
        side_effect=RuntimeError("SECRET_EXCEPTION"),
    ):
        assert diagnostic.record("source_maps", {}) is False

    assert diagnostic.event_count == 1


def test_independent_collection_budgets():
    first = DisclosureDiagnostics()
    second = DisclosureDiagnostics()

    first.record("source_maps", {})

    assert first.event_count == 1
    assert second.event_count == 0


@pytest.mark.parametrize("observation", [None, [], "SECRET", 1])
def test_invalid_observation_is_rejected(observation):
    diagnostic = DisclosureDiagnostics()
    assert diagnostic.record("source_maps", observation) is False
    assert diagnostic.event_count == 0
