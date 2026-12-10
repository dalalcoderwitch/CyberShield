from hashlib import sha256
import json

import pytest

from validation.phase04 import replay


def test_replay_rejects_modified_pin_and_source(monkeypatch, tmp_path):
    identity = {"base_commit": "test", "files": {"scanner.py": "fixture"}}
    path = tmp_path / "pin.json"
    raw = json.dumps(identity).encode()
    path.write_bytes(raw)
    expected = sha256(raw).hexdigest()
    monkeypatch.setattr(replay, "identity", lambda: identity)
    assert replay.require_identity(path, expected) == identity
    with pytest.raises(ValueError, match="pin digest mismatch"):
        replay.require_identity(path, "0" * 64)
    monkeypatch.setattr(replay, "identity", lambda: {**identity, "files": {}})
    with pytest.raises(ValueError, match="bytes changed"):
        replay.require_identity(path, expected)


def test_replay_reports_undefined_metrics_and_retains_abstentions():
    labels = {"one": {"check": "header_hsts", "kind": "security",
                      "label": "PASS", "state": "completed", "verification": "CONFIRMED"}}
    records = [
        {"case_id": "one", "actual": {"label": None, "state": "operational_failure", "verification": None}}
        for _ in range(3)
    ]
    metrics = replay.summarize(records, labels)
    assert metrics["case_count"] == 1
    assert metrics["round_count"] == 3
    assert metrics["decisive_coverage"] == 0
    assert metrics["accuracy_among_decisive"] is None
    assert metrics["confusion_matrix"]["PASS"] == {"operational_failure": 1}
    assert metrics["per_class"]["PASS"]["false_negatives_including_abstentions"] == 1
    assert metrics["per_class"]["VULNERABILITY"]["precision"] is None
