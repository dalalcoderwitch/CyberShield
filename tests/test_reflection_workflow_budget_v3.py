from types import SimpleNamespace
from unittest.mock import patch

import pytest

from security_scanner.checks import reflection_workflow


BASE_URL = "https://ginandjuice.shop/catalog"
ORIGIN = "https://ginandjuice.shop"


def html_sample(size):
    content = (
        '<html><body>'
        '<form action="/catalog" method="GET">'
        '<input type="text" name="searchTerm">'
        '</form>'
        '</body></html>'
    ).encode("utf-8")

    assert len(content) <= size

    return content + b" " * (size - len(content))


def assess(sample, authorized=True):
    return reflection_workflow.assess_reflection_candidate(
        sample,
        base_url=BASE_URL,
        approved_origin=ORIGIN,
        authorization_confirmed=authorized,
        status=200,
        media_type="text/html",
        complete=True,
        sender=lambda *args, **kwargs: None,
    )


def test_complete_catalog_html_16840_bytes_is_supported():
    fake_result = SimpleNamespace(
        state="reflected",
        contexts=("script_code",),
        http_status=200,
    )

    with patch.object(
        reflection_workflow,
        "run_reflection_probe",
        return_value=fake_result,
    ) as probe:
        result = assess(html_sample(16840))

    assert result.state == "reflected"
    assert result.contexts == ("script_code",)
    assert result.candidate_source == "get_form"
    assert result.http_status == 200

    probe.assert_called_once()
    assert (
        probe.call_args.kwargs["authorization_confirmed"]
        is True
    )


def test_oversized_html_does_not_launch_probe():
    with patch.object(
        reflection_workflow,
        "run_reflection_probe",
    ) as probe:
        result = assess(html_sample(20481))

    assert result.state == "inconclusive"
    probe.assert_not_called()


def test_missing_authorization_does_not_launch_probe():
    with patch.object(
        reflection_workflow,
        "run_reflection_probe",
    ) as probe:
        with pytest.raises(PermissionError):
            assess(html_sample(16840), authorized=False)

    probe.assert_not_called()
