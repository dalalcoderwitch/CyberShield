from security_scanner.checks.input_surface import (
    inspect_input_surface,
)
from security_scanner.checks.reflection_candidates import (
    discover_reflection_candidates,
)
from security_scanner.checks.reflection_evidence import (
    inspect_reflection,
)
from security_scanner.checks.disclosure_evidence import (
    local_asset_references,
)

URL = "https://example.test/catalog"
MARKER = "CSCAN_ABC123DEF456"


def padded_html(content, length=16840):
    sample = content.encode("utf-8")
    assert len(sample) <= length
    return sample + b" " * (length - len(sample))


def test_realistic_page_size_supports_input_discovery():
    sample = padded_html(
        "<html><body>"
        "<form action='/search' method='get'>"
        "<input name='q'></form>"
        "</body></html>"
    )

    evidence = inspect_input_surface(
        sample,
        url=URL,
        status=200,
        media_type="text/html",
        complete=True,
    )

    candidates = discover_reflection_candidates(
        sample,
        url=URL,
        status=200,
        media_type="text/html",
        complete=True,
    )

    assert len(sample) == 16840
    assert evidence.state == "observed"
    assert evidence.get_forms == 1
    assert len(candidates) == 1
    assert candidates[0].parameter == "q"


def test_reflection_detected_in_complete_large_html():
    sample = padded_html(
        "<html><body><p>" + MARKER + "</p></body></html>"
    )

    result = inspect_reflection(
        sample,
        marker=MARKER,
        status=200,
        media_type="text/html",
        complete=True,
    )

    assert result.state == "reflected"
    assert result.contexts == ("html_text",)


def test_larger_than_new_limit_stays_inconclusive():
    sample = padded_html("<p>Test</p>", length=20481)

    result = inspect_input_surface(
        sample,
        url=URL,
        status=200,
        media_type="text/html",
        complete=True,
    )

    assert result.state == "inconclusive"


def test_asset_reference_after_old_limit_is_visible():
    sample = (
        b"<html><body>"
        + b" " * 17000
        + b'<script src="/assets/site.js"></script>'
        + b"</body></html>"
    )

    assert "/assets/site.js" in local_asset_references(sample)
