import json
import logging
from collections import Counter
from unittest.mock import patch
from urllib.parse import urlparse

import pytest

from security_scanner import scanner

LOGGER = "security_scanner.disclosure_diagnostics"
TARGET = (urlparse("https://example.com/"), "example.com", ["93.184.216.34"])


def observation():
    return {
        "status": 404,
        "media_type": "unknown",
        "sample": b"SECRET_BODY",
        "complete": True,
        "attempted": True,
        "error": None,
    }


@pytest.mark.parametrize("groups,expected", [
    ({"sensitive_file_exposure"}, {"sensitive_files": 6}),
    ({"directory_listing"}, {"directory_listing": 2}),
    ({"public_security_files"}, {"public_security_files": 3}),
    ({"sensitive_file_exposure", "directory_listing", "public_security_files"},
     {"sensitive_files": 6, "directory_listing": 2, "public_security_files": 3}),
    (set(), {}),
])
def test_group_events_match_actual_probes(groups, expected, caplog):
    with (
        caplog.at_level(logging.DEBUG, logger=LOGGER),
        patch.object(scanner, "_safe_disclosure_get", side_effect=lambda *a, **kw: observation()) as sender,
    ):
        evidence = scanner._collect_disclosure_evidence(
            TARGET, 200, {}, selected_groups=groups,
        )

    events = [
        json.loads(record.getMessage())
        for record in caplog.records if record.name == LOGGER
    ]

    assert Counter(event["group"] for event in events) == expected
    assert len(events) == sender.call_count == evidence.request_count
    assert "SECRET_BODY" not in caplog.text


def test_independent_public_file_events(caplog):
    with (
        caplog.at_level(logging.DEBUG, logger=LOGGER),
        patch.object(scanner, "_safe_disclosure_get", side_effect=lambda *a, **kw: observation()) as sender,
    ):
        results = scanner._collect_public_security_files(TARGET)

    events = [
        json.loads(record.getMessage())
        for record in caplog.records if record.name == LOGGER
    ]

    assert len(results) == len(events) == sender.call_count == 3
    assert all(event["group"] == "public_security_files" for event in events)


def test_logging_failure_does_not_change_evidence():
    with patch.object(scanner, "_safe_disclosure_get", side_effect=lambda *a, **kw: observation()):
        baseline = scanner._collect_disclosure_evidence(TARGET, 200, {})

        with patch(
            "security_scanner.checks.disclosure_diagnostics._LOGGER.debug",
            side_effect=RuntimeError("SECRET_LOG_ERROR"),
        ):
            actual = scanner._collect_disclosure_evidence(TARGET, 200, {})

    assert actual == baseline


def test_passive_collection_has_no_probe_events(caplog):
    with (
        caplog.at_level(logging.DEBUG, logger=LOGGER),
        patch.object(scanner, "_safe_disclosure_get") as sender,
    ):
        result = scanner._collect_disclosure_evidence(
            TARGET, 200, {}, include_supplemental=False,
        )

    sender.assert_not_called()
    assert result.request_count == 0
    assert not [record for record in caplog.records if record.name == LOGGER]
