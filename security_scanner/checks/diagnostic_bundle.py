'''Persist sanitized diagnostic events from one collection.'''

import json
from pathlib import Path

from .disclosure_diagnostics import _GROUPS, _ERRORS, MAX_EVENTS
from .evidence_manifest import write_manifest, verify_manifest

_FIELDS = frozenset({
    "schema_version", "group", "sequence",
    "http_status", "error", "attempted", "complete",
})


def _validate_event(event, sequence):
    if type(event) is not dict or set(event) != _FIELDS:
        raise ValueError("Invalid diagnostic fields")

    if event["schema_version"] != "1.0":
        raise ValueError("Unsupported diagnostic schema")

    group = event["group"]
    if type(group) is not str or group not in _GROUPS:
        raise ValueError("Invalid diagnostic group")

    if type(event["sequence"]) is not int or event["sequence"] != sequence:
        raise ValueError("Invalid diagnostic sequence")

    status = event["http_status"]
    if status is not None and (
        type(status) is not int or not 100 <= status <= 599
    ):
        raise ValueError("Invalid diagnostic status")

    error = event["error"]
    if error is not None and (
        type(error) is not str or error not in (_ERRORS | {"unknown"})
    ):
        raise ValueError("Invalid diagnostic error")

    for key in ("attempted", "complete"):
        if event[key] is not None and type(event[key]) is not bool:
            raise ValueError("Invalid diagnostic boolean")


def save_diagnostic_bundle(root, events):
    if type(events) not in (list, tuple):
        raise ValueError("Diagnostic event sequence required")

    if not 1 <= len(events) <= MAX_EVENTS:
        raise ValueError("Invalid diagnostic event count")

    lines = []

    for sequence, event in enumerate(events, 1):
        _validate_event(event, sequence)
        lines.append(json.dumps(
            event, sort_keys=True, ensure_ascii=True,
            separators=(",", ":"), allow_nan=False,
        ))

    payload = ("\n".join(lines) + "\n").encode("ascii")

    root = Path(root)

    # Never overwrite or append to an existing evidence bundle.
    root.mkdir(parents=False, exist_ok=False)

    with (root / "events.jsonl").open("xb") as stream:
        stream.write(payload)

    manifest = write_manifest(root)
    verify_manifest(root, manifest)

    return manifest
