'''Offline byte-integrity verification for local evidence bundles.'''

import hashlib
import json
import os
from pathlib import Path

MAX_FILES = 256
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MANIFEST_NAME = "manifest.json"


def _canonical(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("ascii")


def _check_path(path):
    if path.is_symlink() or os.path.isjunction(path):
        raise ValueError("Linked evidence paths are not allowed")


def _inventory(root):
    root = Path(root)
    _check_path(root)

    for parent in root.absolute().parents:
        _check_path(parent)

    if not root.is_dir():
        raise ValueError("Evidence directory required")

    entries = []
    total = 0

    def reject_walk_error(error):
        raise ValueError("Evidence directory could not be fully inventoried") from error

    for folder, dirs, files in os.walk(
        root, followlinks=False, onerror=reject_walk_error,
    ):
        for name in dirs:
            _check_path(Path(folder) / name)

        for name in files:
            path = Path(folder) / name
            _check_path(path)

            relative = path.relative_to(root).as_posix()

            if relative == MANIFEST_NAME:
                continue

            if not path.is_file():
                raise ValueError("Nonregular evidence file")

            if len(entries) >= MAX_FILES:
                raise ValueError("Evidence file count exceeded")

            if path.stat().st_size > MAX_FILE_BYTES:
                raise ValueError("Evidence file size exceeded")

            with path.open("rb") as stream:
                raw = stream.read(MAX_FILE_BYTES + 1)

            if len(raw) > MAX_FILE_BYTES:
                raise ValueError("Evidence file size exceeded")

            total += len(raw)

            if total > MAX_TOTAL_BYTES:
                raise ValueError("Evidence total size exceeded")

            entries.append({
                "path": relative,
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            })

    if not entries:
        raise ValueError("Empty evidence bundle")

    return sorted(entries, key=lambda item: item["path"])


def create_manifest(root):
    entries = _inventory(root)

    manifest = {
        "schema_version": "1.0",
        "files": entries,
        "file_count": len(entries),
        "total_bytes": sum(item["bytes"] for item in entries),
        "source_authenticity_verified": False,
    }

    manifest["manifest_id"] = hashlib.sha256(
        _canonical(manifest)
    ).hexdigest()

    return manifest


def write_manifest(root):
    root = Path(root)
    manifest = create_manifest(root)

    with (root / MANIFEST_NAME).open("xb") as stream:
        stream.write(_canonical(manifest) + b"\n")

    return manifest


def verify_manifest(root, manifest):
    if type(manifest) is not dict:
        raise ValueError("Manifest object required")

    if _canonical(manifest) != _canonical(create_manifest(root)):
        raise ValueError("Evidence integrity mismatch")

    return True
