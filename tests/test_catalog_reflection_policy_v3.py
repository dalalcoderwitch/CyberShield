import pytest

from security_scanner.checks.active_reflection_probe import (
    build_reflection_url,
)
from security_scanner.checks.reflection_candidates import (
    discover_reflection_candidates,
)

BASE = "https://ginandjuice.shop/catalog"
MARKER = "CSCAN_ABC123DEF456"


def discover(html):
    return discover_reflection_candidates(
        html.encode("utf-8"),
        url=BASE,
        status=200,
        media_type="text/html",
        complete=True,
    )


def test_catalog_search_form_selected():
    html = (
        '<form action="/catalog" method="GET">'
        '<input name="searchTerm" type="text" value="private">'
        '</form>'
        '<a href="/catalog/product?productId=12">Product</a>'
    )

    items = discover(html)

    assert len(items) == 1
    assert items[0].path == "/catalog"
    assert items[0].parameter == "searchTerm"
    assert items[0].source == "get_form"
    assert "private" not in repr(items)


def test_build_catalog_search_probe_url():
    url = build_reflection_url(
        BASE + "?searchTerm=book",
        MARKER,
    )
    assert url == BASE + "?searchTerm=" + MARKER


def test_product_id_not_approved_as_search_parameter():
    with pytest.raises(ValueError):
        build_reflection_url(
            BASE + "?productId=12",
            MARKER,
        )


def test_product_detail_route_not_approved():
    with pytest.raises(ValueError):
        build_reflection_url(
            "https://ginandjuice.shop/catalog/product?searchTerm=x",
            MARKER,
        )


def test_post_form_not_selected():
    assert discover(
        '<form action="/catalog" method="POST">'
        '<input name="searchTerm"></form>'
    ) == ()


def test_hidden_token_form_not_selected():
    assert discover(
        '<form action="/catalog" method="GET">'
        '<input name="searchTerm">'
        '<input type="hidden" name="csrfToken" value="secret">'
        '</form>'
    ) == ()


def test_external_form_not_selected():
    assert discover(
        '<form action="https://other.test/catalog">'
        '<input name="searchTerm"></form>'
    ) == ()


def test_unknown_route_still_rejected():
    with pytest.raises(ValueError):
        build_reflection_url(
            "https://ginandjuice.shop/account/delete?searchTerm=x",
            MARKER,
        )
