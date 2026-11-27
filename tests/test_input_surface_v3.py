from security_scanner.checks.input_surface import inspect_input_surface


def inspect(html, url="https://example.test/home", **changes):
    params = dict(
        url=url,
        status=200,
        media_type="text/html",
        complete=True,
    )
    params.update(changes)

    return inspect_input_surface(
        html.encode("utf-8"), **params
    )


def test_get_form():
    result = inspect(
        '<form action="/find">'
        '<input name="q" value="private"></form>'
    )
    assert (
        result.state,
        result.get_forms,
        result.named_controls,
    ) == ("observed", 1, 1)
    assert "private" not in repr(result)


def test_post_form():
    result = inspect(
        '<form method="POST">'
        '<textarea name="message"></textarea></form>'
    )
    assert (result.post_forms, result.named_controls) == (1, 1)


def test_query_fields():
    result = inspect(
        "<p>OK</p>",
        url="https://example.test/?a=1&b=2",
    )
    assert result.url_query_fields == 2


def test_query_link():
    result = inspect(
        '<a href="/search?term=something">Search</a>'
    )
    assert result.query_links == 1


def test_external_form():
    result = inspect(
        '<form action="https://other.test/">'
        '<input name="x"></form>'
    )
    assert (
        result.get_forms,
        result.excluded_forms,
        result.named_controls,
    ) == (0, 1, 0)


def test_incomplete_response():
    assert inspect(
        '<form action="/">',
        complete=False,
    ).state == "inconclusive"


def test_wrong_media_type():
    assert inspect(
        "hello",
        media_type="application/json",
    ).state == "inconclusive"


def test_no_input_does_not_mean_safe():
    assert inspect("<p>hello</p>").state == "none_observed"


def test_base_url_requires_review():
    assert inspect(
        '<base href="https://other.test/">'
        '<form></form>'
    ).state == "inconclusive"


def test_formaction_requires_review():
    assert inspect(
        '<form><button '
        'formaction="https://other.test/" '
        'name="send"></button></form>'
    ).state == "inconclusive"
