from security_scanner.checks.reflection_candidates import (
    discover_reflection_candidates,
)


def discover(html, url="https://example.test/", **overrides):
    options = {
        "url": url,
        "status": 200,
        "media_type": "text/html",
        "complete": True,
    }
    options.update(overrides)

    return discover_reflection_candidates(
        html.encode("utf-8"), **options
    )


def test_get_form_discovered_without_value():
    items = discover(
        '<form action="/search" method="GET">'
        '<input name="q" value="SECRET_123"></form>'
    )
    assert len(items) == 1
    assert items[0].path == "/search"
    assert items[0].parameter == "q"
    assert items[0].source == "get_form"
    assert "SECRET" not in repr(items)


def test_target_query_parameter():
    items = discover(
        "<p>OK</p>",
        url="https://example.test/find?term=ABC",
    )
    assert len(items) == 1
    assert items[0].parameter == "term"


def test_same_origin_query_link():
    items = discover(
        '<a href="/catalog/filter?query=YES">Find</a>'
    )
    assert len(items) == 1
    assert items[0].path == "/catalog/filter"


def test_external_link_excluded():
    assert discover(
        '<a href="https://other.test/search?q=x">A</a>'
    ) == ()


def test_multiple_query_fields_excluded():
    assert discover(
        '<a href="/search?q=x&token=y">A</a>'
    ) == ()


def test_password_form_excluded():
    assert discover(
        '<form action="/search">'
        '<input name="q">'
        '<input type="password" name="pw">'
        '</form>'
    ) == ()


def test_post_form_excluded():
    assert discover(
        '<form action="/search" method="POST">'
        '<input name="q"></form>'
    ) == ()


def test_unapproved_route_excluded():
    assert discover(
        '<a href="/logout?q=hello">A</a>'
    ) == ()


def test_base_tag_fails_closed():
    assert discover(
        '<a href="/search?q=x">A</a>'
        '<base href="https://other.test/">'
    ) == ()


def test_incomplete_html_rejected():
    assert discover(
        '<a href="/search?q=x">A</a>',
        complete=False,
    ) == ()


def test_multiple_form_fields_excluded():
    assert discover(
        '<form action="/search">'
        '<input name="q">'
        '<input name="other"></form>'
    ) == ()


def test_formaction_excluded():
    assert discover(
        '<form action="/search">'
        '<button name="q" formaction="/other">'
        'Send</button></form>'
    ) == ()


def test_original_values_never_retained():
    items = discover(
        '<a href="/search?q=PRIVATE123">A</a>'
    )
    assert "PRIVATE123" not in repr(items)
    assert "https:" not in repr(items)
