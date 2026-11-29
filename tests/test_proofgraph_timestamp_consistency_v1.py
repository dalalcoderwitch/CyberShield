"""Adversarial timestamp tests for ProofGraph v2."""

import pytest

from test_proofgraph_http_status_types_v1 import (
    build,
    evidence_records,
)


def test_separate_requests_with_valid_timestamps_are_accepted():
    reflection, encoding = evidence_records()

    result = build(reflection, encoding)

    provenance = result["evidence_provenance"]

    assert provenance["source_count"] == 2
    assert provenance["same_http_response"] is False
    assert result["vulnerability_confirmed"] is False
    assert result["xss_verification"] == "not_verified"


@pytest.mark.parametrize("source", ["reflection", "encoding"])
@pytest.mark.parametrize(
    "invalid_timestamp",
    [
        "not-a-timestamp",
        "2026-11-27T12:00:00",
        1701086400,
    ],
    ids=[
        "malformed",
        "missing-timezone",
        "wrong-type",
    ],
)
def test_invalid_evidence_timestamp_is_rejected(
    source,
    invalid_timestamp,
):
    reflection, encoding = evidence_records()

    record = (
        reflection if source == "reflection" else encoding
    )

    record["checked_at_utc"] = invalid_timestamp

    with pytest.raises(ValueError):
        build(reflection, encoding)
