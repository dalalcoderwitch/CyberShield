import pytest

from security_scanner.checks.context import CheckContext
from security_scanner.checks.evidence import EvidenceCollection
from security_scanner.checks.limits import (
    MAX_RESPONSE_HEADER_COUNT,
    MAX_RESPONSE_HEADER_BYTES,
)


def context(**kwargs):
    return CheckContext(
        safe_target_url="https://example.com",
        http_status=200,
        **kwargs,
    )


def evidence(**kwargs):
    return EvidenceCollection(http_status=200, **kwargs)


@pytest.mark.parametrize("factory", [context, evidence])
@pytest.mark.parametrize("values", [
    ("x",) * (MAX_RESPONSE_HEADER_COUNT + 1),
    ("x" * (MAX_RESPONSE_HEADER_BYTES + 1),),
])
def test_cors_limits_match(factory, values):
    with pytest.raises(ValueError):
        factory(
            cors_probe_available=True,
            cors_headers={"vary": values},
        )


@pytest.mark.parametrize("factory", [context, evidence])
@pytest.mark.parametrize("values", [
    ("/x",) * (MAX_RESPONSE_HEADER_COUNT + 1),
    ("x" * 8193,),
])
def test_redirect_limits_match(factory, values):
    with pytest.raises(ValueError):
        factory(
            redirect_evidence_available=True,
            redirect_location_values=values,
        )


@pytest.mark.parametrize("factory", [context, evidence])
def test_valid_cors_duplicates_preserved(factory):
    obj = factory(
        cors_probe_available=True,
        cors_headers={
            "Vary": ("Origin",),
            "vary": ("Accept-Encoding",),
        },
    )
    assert obj.cors_headers["vary"] == (
        "Origin", "Accept-Encoding"
    )


@pytest.mark.parametrize("factory", [context, evidence])
def test_valid_redirect_boundary_preserved(factory):
    values = ("x" * 8192,)
    obj = factory(
        redirect_evidence_available=True,
        redirect_location_values=values,
    )
    assert obj.redirect_location_values == values
