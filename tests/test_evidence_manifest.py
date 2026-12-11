import json

import pytest

from security_scanner.checks import evidence_manifest as em


@pytest.fixture
def bundle(tmp_path):
    (tmp_path / "report.json").write_bytes(b'{"status":"completed"}')
    (tmp_path / "events.jsonl").write_bytes(b'{"sequence":1}\n')
    return tmp_path


def test_manifest_roundtrip(bundle):
    manifest = em.write_manifest(bundle)

    saved = json.loads(
        (bundle / em.MANIFEST_NAME).read_bytes()
    )

    assert saved == manifest
    assert em.verify_manifest(bundle, saved)
    assert manifest["file_count"] == 2


def test_manifest_is_deterministic(bundle):
    assert em.create_manifest(bundle) == em.create_manifest(bundle)


@pytest.mark.parametrize("change", [
    "modify", "remove", "add", "rename",
])
def test_bundle_changes_detected(bundle, change):
    manifest = em.create_manifest(bundle)
    report = bundle / "report.json"

    if change == "modify":
        report.write_bytes(b"changed")
    elif change == "remove":
        report.unlink()
    elif change == "add":
        (bundle / "extra.json").write_bytes(b"{}")
    else:
        report.rename(bundle / "renamed.json")

    with pytest.raises(ValueError):
        em.verify_manifest(bundle, manifest)


def test_manifest_cannot_be_overwritten(bundle):
    em.write_manifest(bundle)

    with pytest.raises(FileExistsError):
        em.write_manifest(bundle)


def test_manifest_tampering_detected(bundle):
    manifest = em.create_manifest(bundle)
    manifest["file_count"] = 99

    with pytest.raises(ValueError):
        em.verify_manifest(bundle, manifest)


def test_empty_bundle_rejected(tmp_path):
    with pytest.raises(ValueError):
        em.create_manifest(tmp_path)


def test_file_count_limit(bundle, monkeypatch):
    monkeypatch.setattr(em, "MAX_FILES", 1)

    with pytest.raises(ValueError):
        em.create_manifest(bundle)


def test_file_size_limit(bundle, monkeypatch):
    monkeypatch.setattr(em, "MAX_FILE_BYTES", 1)

    with pytest.raises(ValueError):
        em.create_manifest(bundle)


def test_total_size_limit(bundle, monkeypatch):
    monkeypatch.setattr(em, "MAX_TOTAL_BYTES", 1)

    with pytest.raises(ValueError):
        em.create_manifest(bundle)


def test_nested_evidence_is_included(bundle):
    nested = bundle / "oracle"
    nested.mkdir()
    (nested / "result.json").write_bytes(b"{}")

    manifest = em.create_manifest(bundle)

    assert "oracle/result.json" in [
        item["path"] for item in manifest["files"]
    ]


def test_authenticity_is_not_claimed(bundle):
    manifest = em.create_manifest(bundle)

    assert manifest["source_authenticity_verified"] is False


def test_absolute_paths_not_recorded(bundle):
    manifest = em.create_manifest(bundle)

    assert str(bundle) not in json.dumps(manifest)


def test_raw_evidence_not_copied(bundle):
    (bundle / "report.json").write_bytes(b"SECRET_RESPONSE_BODY")

    assert "SECRET_RESPONSE_BODY" not in json.dumps(
        em.create_manifest(bundle)
    )


def test_linked_path_rejected(bundle, monkeypatch):
    monkeypatch.setattr(
        em.os.path, "isjunction",
        lambda path: path.name == "report.json",
    )

    with pytest.raises(ValueError):
        em.create_manifest(bundle)


def test_unreadable_directory_fails_closed(bundle, monkeypatch):
    def failed_walk(*args, **kwargs):
        kwargs["onerror"](PermissionError("unreadable"))
        return iter(())

    monkeypatch.setattr(em.os, "walk", failed_walk)

    with pytest.raises(ValueError, match="fully inventoried"):
        em.create_manifest(bundle)


def test_exact_file_hashes(bundle):
    import hashlib

    manifest = em.create_manifest(bundle)

    for entry in manifest["files"]:
        raw = (bundle / entry["path"]).read_bytes()

        assert entry["sha256"] == hashlib.sha256(raw).hexdigest()
        assert entry["bytes"] == len(raw)

    assert manifest["total_bytes"] == sum(
        entry["bytes"] for entry in manifest["files"]
    )


def test_linked_ancestor_rejected(bundle, monkeypatch):
    ancestor = bundle.parent

    monkeypatch.setattr(
        em.os.path, "isjunction",
        lambda path: path == ancestor,
    )

    with pytest.raises(ValueError, match="Linked"):
        em.create_manifest(bundle)


def test_linked_manifest_rejected(bundle, monkeypatch):
    em.write_manifest(bundle)

    monkeypatch.setattr(
        em.os.path, "isjunction",
        lambda path: path.name == em.MANIFEST_NAME,
    )

    with pytest.raises(ValueError, match="Linked"):
        em.create_manifest(bundle)


def test_manifest_file_is_excluded_from_inventory(bundle):
    original = em.create_manifest(bundle)
    em.write_manifest(bundle)

    assert em.create_manifest(bundle) == original
