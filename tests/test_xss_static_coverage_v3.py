import pytest

from security_scanner.checks.passive_evidence import (
    collect_passive_xss_sample,
)


def observe(script, *, complete=True, status=200):
    html = (
        "<html><body><script>"
        + script
        + "</script></body></html>"
    ).encode("utf-8")

    return collect_passive_xss_sample(
        html,
        status=status,
        media_type="text/html",
        complete=complete,
    ).state


@pytest.mark.parametrize("script", [
    "document.body.innerHTML = location.hash;",
    "document.getElementById('out').innerHTML = window.location.search;",
    "document.querySelector('#out').innerHTML = location.hash;",
    "document.querySelector('#out').innerHTML = window.location.search;",
])
def test_direct_source_to_html_sink_detected(script):
    assert observe(script) == "direct_url_html_sink"


def test_safe_text_content_not_flagged():
    assert observe(
        "document.querySelector('#out').textContent = location.hash;"
    ) == "no_indicator"


def test_source_mentioned_in_string_not_flagged():
    script = (
        'const example = '
        '"document.querySelector(\'#out\').innerHTML = location.hash";'
    )
    assert observe(script) == "no_indicator"


def test_source_mentioned_in_comment_not_flagged():
    script = (
        "// document.querySelector('#out').innerHTML = location.hash;\n"
        "const result = 1;"
    )
    assert observe(script) == "no_indicator"


def test_incomplete_sample_is_inconclusive():
    assert observe(
        "document.body.innerHTML = location.hash;",
        complete=False,
    ) == "inconclusive"


def test_partial_http_response_is_inconclusive():
    assert observe(
        "document.body.innerHTML = location.hash;",
        status=206,
    ) == "inconclusive"
