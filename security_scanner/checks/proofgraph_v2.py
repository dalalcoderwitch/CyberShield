"""ProofGraph v2: combine separately collected sanitized evidence.

Offline only. Does not send requests, execute code, retain raw
markers, or claim that observed escaping establishes XSS safety.
"""

from hashlib import sha256
from types import SimpleNamespace
from urllib.parse import urlsplit
import json
import re

from .encoding_evidence import CATEGORIES
from .proofgraph_investigation import build_investigation_report


def _validate_scope(reflection, encoding):
    keys = ("target_origin", "path", "parameter")

    for key in keys:
        value = reflection.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError("Invalid evidence scope")
        if value != encoding.get(key):
            raise ValueError("Evidence sources target different inputs")

    origin = reflection["target_origin"]

    try:
        parsed = urlsplit(origin)
        valid = (
            parsed.scheme == "https"
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 443)
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
            and len(origin) <= 300
        )
    except ValueError:
        valid = False

    if not valid:
        raise ValueError("Invalid HTTPS evidence origin")

    path = reflection["path"]
    parameter = reflection["parameter"]

    if (
        len(path) > 128
        or not path.startswith("/")
        or path.startswith("//")
        or any(char in path for char in "\\?#")
        or any(ord(char) < 32 or ord(char) == 127 for char in path)
        or re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", parameter) is None
    ):
        raise ValueError("Unsupported evidence input")


def _validate_evidence_timestamps(reflection, encoding):
    """Validate timezone-aware source timestamp claims."""

    from datetime import datetime

    for record in (reflection, encoding):
        value = record.get("checked_at_utc")

        if (
            type(value) is not str
            or not 1 <= len(value) <= 64
        ):
            raise ValueError(
                "Missing or invalid evidence timestamp"
            )

        try:
            parsed = datetime.fromisoformat(value)

            if parsed.utcoffset() is None:
                raise ValueError(
                    "Evidence timestamp requires timezone"
                )

        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(
                "Invalid evidence timestamp"
            ) from exc

def _validate_encoding(encoding):
    if (
        type(encoding.get("http_status")) is not int
        or encoding.get("http_status") != 200
        or encoding.get("sample_complete") is not True
        or encoding.get("request_error") is not None
    ):
        raise ValueError("Incomplete encoding response")

    evidence = encoding.get("encoding_evidence")

    if not isinstance(evidence, dict):
        raise ValueError("Missing encoding evidence")

    counts = evidence.get("encoding_categories")
    occurrences = evidence.get("script_occurrences")

    if (
        evidence.get("schema_version") != "1.0"
        or evidence.get("state") != "observed"
        or evidence.get("xss_verification") != "not_verified"
        or evidence.get("vulnerability_confirmed") is not False
        or not isinstance(counts, dict)
        or set(counts) != set(CATEGORIES)
        or type(occurrences) is not int
        or not 1 <= occurrences <= 32
        or any(
            type(counts[key]) is not int
            or counts[key] < 0
            or counts[key] > 32
            for key in CATEGORIES
        )
        or sum(counts.values()) != occurrences
    ):
        raise ValueError("Invalid or inconsistent encoding evidence")

    return {
        key: counts[key]
        for key in CATEGORIES
    }, occurrences


def build_proofgraph_v2(
    reflection,
    encoding,
    *,
    candidate_source,
):
    """Create a six-stage investigation from two sanitized records.

    Candidate provenance must come from prior independent input
    discovery and is supplied explicitly by the caller.
    """

    if type(reflection) is not dict or type(encoding) is not dict:
        raise TypeError("Expected two sanitized evidence dictionaries")

    if candidate_source not in (
        "get_form", "link", "url", "current_url"
    ):
        raise ValueError("Unsupported candidate provenance")

    _validate_scope(reflection, encoding)
    _validate_evidence_timestamps(reflection, encoding)

    if (
        type(reflection.get("http_status")) is not int
        or reflection.get("http_status") != 200
        or reflection.get("reflection_state") != "reflected"
        or reflection.get("contexts") != ["script_code"]
        or reflection.get("xss_confirmed") is not False
    ):
        raise ValueError("Unsupported reflection evidence")

    counts, occurrences = _validate_encoding(encoding)

    observation = SimpleNamespace(
        state="reflected",
        contexts=("script_code",),
        http_status=200,
        candidate_source=candidate_source,
    )

    report = build_investigation_report(observation).to_dict()

    graph = report["proof_graph"]
    nodes = graph["nodes"]
    links = graph["links"]

    index = next(
        (
            i for i, node in enumerate(nodes)
            if node["id"] == "encoding_review"
        ),
        None,
    )

    if index is None:
        raise ValueError("Unexpected base graph structure")

    nodes.insert(index, {
        "id": "encoding_behavior",
        "label": "Observed encoding behavior",
        "state": "observed",
        "explanation": (
            "A separate harmless apostrophe probe observed "
            "encoding categories. This does not establish "
            "correct output encoding or XSS exploitability."
        ),
        "contexts": ["script_code"],
        "script_occurrences": occurrences,
        "encoding_categories": counts,
    })

    old_link = {
        "source": "context_classification",
        "target": "encoding_review",
        "relationship": "requires_review",
    }

    if old_link not in links:
        raise ValueError("Unexpected base graph links")

    links.remove(old_link)

    links.extend((
        {
            "source": "context_classification",
            "target": "encoding_behavior",
            "relationship": "separate_request_observation",
        },
        {
            "source": "encoding_behavior",
            "target": "encoding_review",
            "relationship": "requires_security_review",
        },
    ))

    plan = report["evidence_plan"]
    plan["resolved_nodes"] += 1
    plan["total_nodes"] += 1

    report["schema_version"] = "2.0"
    graph["schema_version"] = "2.0"
    plan["schema_version"] = "2.0"

    report["evidence_provenance"] = {
        "source_count": 2,
        "same_origin_path_parameter": True,
        "same_http_response": False,
        "candidate_source": candidate_source,
        "candidate_source_basis": "caller_supplied_prior_discovery",
        "raw_response_retained": False,
    }

    report["limitations"].extend((
        "Reflection and encoding were tested in separate requests.",
        "Encoding categories do not establish correct escaping.",
        "No JavaScript execution or XSS exploitation was verified.",
        "The caller must independently substantiate input provenance.",
        "The report ID is content-derived, not a digital signature.",
    ))

    report["xss_verification"] = "not_verified"
    report["vulnerability_confirmed"] = False

    report.pop("report_id", None)

    canonical = json.dumps(
        report,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")

    if len(canonical) > 8192:
        raise ValueError("ProofGraph v2 exceeds size budget")

    report["report_id"] = (
        "PG2-" + sha256(canonical).hexdigest()[:20]
    )

    return report
