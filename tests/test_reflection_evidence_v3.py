import pytest

from security_scanner.checks.reflection_evidence import (
    inspect_reflection,
)

MARKER = "CSCAN_ABC123DEF456"


def inspect(html, **overrides):
    params = {
        "marker": MARKER,
        "status": 200,
        "media_type": "text/html",
        "complete": True,
    }
    params.update(overrides)

    return inspect_reflection(
        html.encode("utf-8"),
        **params,
    )


def test_no_reflection():
    assert inspect("<p>Hello</p>").state == "not_reflected"


def test_html_text():
    result = inspect(f"<p>{MARKER}</p>")
    assert result.contexts == ("html_text",)


def test_attribute():
    result = inspect(f'<input value="{MARKER}">')
    assert result.contexts == ("attribute",)


def test_script_code():
    result = inspect(
        f"<script>const result = '{MARKER}';</script>"
    )
    assert result.contexts == ("script_code",)


def test_json_script_is_not_executable_js_context():
    result = inspect(
        f'<script type="application/json">{MARKER}</script>'
    )
    assert result.contexts == ("script_data",)


def test_style_context():
    result = inspect(f"<style>/* {MARKER} */</style>")
    assert result.contexts == ("style_text",)


def test_comment_context():
    result = inspect(f"<!-- {MARKER} -->")
    assert result.contexts == ("comment",)


def test_multiple_contexts():
    result = inspect(
        f"<p>{MARKER}</p>"
        f'<input value="{MARKER}">'
    )
    assert result.contexts == ("attribute", "html_text")


def test_no_raw_values_retained():
    result = inspect(f"<p>{MARKER}</p>")
    assert MARKER not in repr(result)


def test_partial_response_inconclusive():
    assert inspect(
        f"<p>{MARKER}</p>",
        status=206,
    ).state == "inconclusive"


def test_incomplete_sample_inconclusive():
    assert inspect(
        f"<p>{MARKER}</p>",
        complete=False,
    ).state == "inconclusive"


def test_wrong_media_type_inconclusive():
    assert inspect(
        f"<p>{MARKER}</p>",
        media_type="application/json",
    ).state == "inconclusive"


def test_oversized_sample_inconclusive():
    assert inspect(
        "<p>" + MARKER + "</p>" + ("x" * 21000)
    ).state == "inconclusive"


def test_unclosed_script_inconclusive():
    assert inspect(
        f"<script>const value = '{MARKER}';"
    ).state == "inconclusive"


def test_invalid_marker_rejected():
    with pytest.raises(ValueError):
        inspect("<p>bad</p>", marker="<script>alert(1)</script>")
