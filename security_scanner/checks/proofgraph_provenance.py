"""Offline, reproducible ProofGraph v2 evidence provenance.

Binds the exact bytes of two local evidence records to a
recomputed investigation report. Not an authenticity signature.
"""

from datetime import datetime, timezone
from hashlib import sha256
import json

from .proofgraph_v2 import build_proofgraph_v2


MAX_SOURCE_BYTES = 65536
MAX_MANIFEST_BYTES = 4096


def _reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("Nonstandard JSON constant")


def _load_record(raw):
    if (
        type(raw) is not bytes
        or not raw
        or len(raw) > MAX_SOURCE_BYTES
    ):
        raise ValueError("Invalid record byte size or type")

    try:
        result = json.loads(
            raw.decode("utf-8", "strict"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid JSON evidence") from exc

    if type(result) is not dict:
        raise ValueError("Evidence must be a JSON object")

    return result


def _timestamp(record):
    value = record.get("checked_at_utc")

    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("Missing or invalid evidence timestamp")

    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise ValueError("Timestamp requires timezone")
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid evidence timestamp") from exc


def _canonical(value):
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("ascii")


def create_provenance_manifest(
    reflection_bytes,
    encoding_bytes,
    report_bytes,
    *,
    candidate_source,
):
    """Verify reproducibility and record local byte fingerprints."""

    reflection = _load_record(reflection_bytes)
    encoding = _load_record(encoding_bytes)
    report = _load_record(report_bytes)

    first = _timestamp(reflection)
    second = _timestamp(encoding)

    reproduced = build_proofgraph_v2(
        reflection,
        encoding,
        candidate_source=candidate_source,
    )

    if _canonical(reproduced) != _canonical(report):
        raise ValueError(
            "Saved report cannot be reproduced from sources"
        )

    provenance = report.get("evidence_provenance", {})

    if (
        provenance.get("source_count") != 2
        or provenance.get("same_http_response") is not False
        or provenance.get("candidate_source")
        != candidate_source
        or provenance.get("candidate_source_basis")
        != "caller_supplied_prior_discovery"
    ):
        raise ValueError("Inconsistent provenance claims")

    scope = {
        key: reflection[key]
        for key in ("target_origin", "path", "parameter")
    }

    manifest = {
        "schema_version": "1.0",
        "manifest_type": "proofgraph_v2_provenance",
        "report_id": report["report_id"],
        "scope": scope,
        "sources": {
            "reflection": {
                "sha256": sha256(
                    reflection_bytes
                ).hexdigest(),
                "checked_at_utc": first.isoformat(),
            },
            "encoding": {
                "sha256": sha256(
                    encoding_bytes
                ).hexdigest(),
                "checked_at_utc": second.isoformat(),
            },
        },
        "report_sha256": sha256(
            report_bytes
        ).hexdigest(),
        "timeline": {
            "gap_seconds": abs(
                (second - first).total_seconds()
            ),
            "same_http_response": False,
            "timestamp_basis": "source_record_claims",
        },
        "candidate_discovery": {
            "source": candidate_source,
            "independently_verified": False,
        },
        "verification": {
            "report_reproduced": True,
            "local_byte_hashes_recorded": True,
            "source_authenticity_verified": False,
            "xss_exploitability_verified": False,
        },
        "limitations": [
            "Hashes identify local bytes, not their origin.",
            "Source timestamps are self-reported metadata.",
            "Input discovery requires independent evidence.",
            "Two requests do not establish one response state.",
            "This manifest is not digitally signed.",
        ],
    }

    manifest["manifest_id"] = (
        "PGP-" + sha256(_canonical(manifest)).hexdigest()
    )

    if len(_canonical(manifest)) > MAX_MANIFEST_BYTES:
        raise ValueError("Provenance manifest exceeds size budget")

    return manifest


def verify_provenance_manifest(
    manifest,
    reflection_bytes,
    encoding_bytes,
    report_bytes,
    *,
    candidate_source,
):
    """Verify the manifest against available local source bytes."""

    if type(manifest) is not dict:
        raise TypeError("Invalid manifest")

    expected = create_provenance_manifest(
        reflection_bytes,
        encoding_bytes,
        report_bytes,
        candidate_source=candidate_source,
    )

    if _canonical(manifest) != _canonical(expected):
        raise ValueError(
            "Manifest differs from current evidence records"
        )

    return True
