import json
import logging

import pytest

from security_scanner.checks.diagnostic_bundle import save_diagnostic_bundle
from security_scanner.checks.disclosure_diagnostics import DisclosureDiagnostics
from security_scanner.checks.evidence_manifest import verify_manifest


def event(sequence=1):
    return {
        "schema_version": "1.0",
        "group": "public_security_files",
        "sequence": sequence,
        "http_status": 200,
        "error": None,
        "attempted": True,
        "complete": True,
    }


def test_bundle_roundtrip(tmp_path):
    root = tmp_path / "bundle"
    events = [event(1), event(2), event(3)]

    manifest = save_diagnostic_bundle(root, events)

    saved = [
        json.loads(line)
        for line in (root / "events.jsonl").read_bytes().splitlines()
    ]

    assert saved == events
    assert verify_manifest(root, manifest)
    assert manifest["file_count"] == 1


@pytest.mark.parametrize("key,value", [
    ("group", "SECRET_GROUP"),
    ("error", "SECRET_ERROR"),
    ("http_status", True),
    ("http_status", 600),
    ("sequence", 2),
    ("sequence", True),
    ("attempted", 1),
    ("complete", "true"),
    ("schema_version", "2.0"),
    ("url", "SECRET_URL"),
    ("sample", "SECRET_BODY"),
])
def test_invalid_event_rejected_before_writing(tmp_path, key, value):
    root = tmp_path / "bundle"
    invalid = event()
    invalid[key] = value

    with pytest.raises(ValueError):
        save_diagnostic_bundle(root, [invalid])

    assert not root.exists()


@pytest.mark.parametrize("events", [
    [], [event(i) for i in range(1, 15)], {}, None,
])
def test_invalid_collection_rejected(tmp_path, events):
    root = tmp_path / "bundle"

    with pytest.raises(ValueError):
        save_diagnostic_bundle(root, events)

    assert not root.exists()


def test_existing_bundle_not_overwritten(tmp_path):
    root = tmp_path / "bundle"
    save_diagnostic_bundle(root, [event()])
    original = (root / "events.jsonl").read_bytes()

    with pytest.raises(FileExistsError):
        save_diagnostic_bundle(root, [event()])

    assert (root / "events.jsonl").read_bytes() == original


def test_tampering_detected(tmp_path):
    root = tmp_path / "bundle"
    manifest = save_diagnostic_bundle(root, [event()])

    (root / "events.jsonl").write_bytes(b"changed")

    with pytest.raises(ValueError):
        verify_manifest(root, manifest)


def test_actual_diagnostic_events_can_be_preserved(tmp_path, caplog):
    logger = "security_scanner.disclosure_diagnostics"

    with caplog.at_level(logging.DEBUG, logger=logger):
        diagnostics = DisclosureDiagnostics()

        for status in (200, 404, 410):
            diagnostics.record("public_security_files", {
                "status": status,
                "attempted": True,
                "complete": True,
                "sample": b"SECRET_BODY",
            })

    events = [
        json.loads(record.getMessage())
        for record in caplog.records if record.name == logger
    ]

    root = tmp_path / "bundle"
    manifest = save_diagnostic_bundle(root, events)

    assert len(events) == 3
    assert verify_manifest(root, manifest)
    assert b"SECRET_BODY" not in (root / "events.jsonl").read_bytes()
