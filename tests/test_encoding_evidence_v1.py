import json

import pytest

from security_scanner.checks.encoding_evidence import (
    inspect_encoding_sample,
)

MARKER = "CSCAN_ABCDEF0123456789"


def html_with(suffix):
    return (
        "<script>const term = '"
        + MARKER
        + suffix
        + "';</script>"
    ).encode("utf-8")


def inspect(sample, **overrides):
    args = {
        "marker": MARKER,
        "status": 200,
        "media_type": "text/html",
        "complete": True,
    }
    args.update(overrides)

    return inspect_encoding_sample(sample, **args)


@pytest.mark.parametrize(
    "suffix,category",
    [
        (r"\'Z", "backslash_escaped"),
        (r"\u0027Z", "javascript_unicode"),
        ("%27Z", "url_encoded"),
        ("&#39;Z", "html_entity"),
        ("'Z", "raw_apostrophe"),
    ],
)
def test_encoding_categories(suffix, category):
    observation = inspect(html_with(suffix))
    data = observation.to_dict()

    assert data["state"] == "observed"
    assert data["script_occurrences"] == 1
    assert data["encoding_categories"][category] == 1
    assert data["vulnerability_confirmed"] is False


def test_multiple_contextual_observations():
    sample = (
        b"<script>"
        + MARKER.encode() + r"\'Z".encode()
        + b";"
        + MARKER.encode() + b"%27Z"
        + b";</script>"
    )

    data = inspect(sample).to_dict()

    assert data["script_occurrences"] == 2
    assert data["encoding_categories"]["backslash_escaped"] == 1
    assert data["encoding_categories"]["url_encoded"] == 1


def test_complete_html_above_old_limit_is_supported():
    sample = html_with(r"\'Z")
    sample += b" " * (16840 - len(sample))

    assert len(sample) == 16840
    assert inspect(sample).state == "observed"


def test_oversized_sample_is_inconclusive():
    sample = html_with("'Z")
    sample += b" " * (20481 - len(sample))

    assert inspect(sample).state == "inconclusive"


def test_incomplete_sample_is_inconclusive():
    assert inspect(
        html_with("'Z"),
        complete=False,
    ).state == "inconclusive"


def test_missing_marker_is_not_observed():
    assert inspect(
        b"<script>let x = 'ordinary';</script>"
    ).state == "not_observed"


def test_invalid_utf8_is_inconclusive():
    assert inspect(b"<script>\xff</script>").state == "inconclusive"


def test_non_executable_script_is_ignored():
    sample = (
        '<script type="application/ld+json">'
        + MARKER + "'Z"
        + "</script>"
    ).encode()

    assert inspect(sample).state == "not_observed"


def test_external_script_is_ignored():
    sample = (
        '<script src="/a.js">'
        + MARKER + "'Z"
        + "</script>"
    ).encode()

    assert inspect(sample).state == "not_observed"


def test_raw_values_are_not_serialized():
    data = inspect(html_with("'Z")).to_dict()
    serialized = json.dumps(data)

    assert MARKER not in serialized
    assert "const term" not in serialized
    assert "not_verified" in serialized


def test_excessive_occurrences_fail_closed():
    sample = (
        b"<script>"
        + (MARKER.encode() + b"'Z;") * 33
        + b"</script>"
    )

    assert inspect(sample).state == "inconclusive"
