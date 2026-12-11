import pytest
from security_scanner.checks.context import CheckContext
from security_scanner.checks.evidence import EvidenceCollection

@pytest.mark.parametrize("error", [
    None, "timeout", "connection", "dns_timeout",
    "dns_error", "dns_capacity", "internal",
    "tls", "invalid", "not_allowed",
])
def test_connection_error_preserved(error):
    context = CheckContext(
        safe_target_url="https://example.invalid",
        http_status=200 if error is None else None,
        connection_error=error,
    )
    evidence = EvidenceCollection.from_context(context)
    assert evidence.connection_error == error
    assert evidence.http_status == context.http_status

@pytest.mark.parametrize("error", [
    None, "timeout", "dns_timeout", "dns_capacity", "dns_error",
])
@pytest.mark.parametrize("status", [None, 200])
def test_redirect_dns_error_preserved(error, status):
    context = CheckContext(
        safe_target_url="https://example.invalid",
        http_status=status,
        redirect_dns_error=error,
    )
    assert EvidenceCollection.from_context(context).redirect_dns_error == error

@pytest.mark.parametrize("error", ["unknown", "", 123, True, []])
def test_invalid_redirect_dns_error(error):
    with pytest.raises((TypeError, ValueError)):
        CheckContext(
            safe_target_url="https://example.invalid",
            redirect_dns_error=error,
        )
    with pytest.raises((TypeError, ValueError)):
        EvidenceCollection(http_status=None, redirect_dns_error=error)

def test_tls_filter_consistency():
    metadata = {
        "version": "TLSv1.3",
        "chain_available": True,
        "unexpected_field": "SYNTHETIC_MARKER",
    }
    context = CheckContext(
        safe_target_url="https://example.invalid",
        tls_metadata=metadata,
    )
    direct = EvidenceCollection(http_status=None, tls_metadata=metadata)
    converted = EvidenceCollection.from_context(context)
    assert dict(direct.tls_metadata) == dict(converted.tls_metadata)
    assert "unexpected_field" not in direct.tls_metadata

def test_independent_evidence_preserved():
    context = CheckContext(
        safe_target_url="https://example.invalid",
        connection_error="timeout",
        tls_verified=True,
        tls_metadata={"version": "TLSv1.3"},
        http_probe_status=301,
        redirect_dns_answers=("192.0.2.1",),
    )
    evidence = EvidenceCollection.from_context(context)
    assert evidence.connection_error == "timeout"
    assert evidence.http_status is None
    assert evidence.tls_verified is True
    assert evidence.http_probe_status == 301
    assert evidence.redirect_dns_answers == ("192.0.2.1",)

@pytest.mark.parametrize("value", [123, True, []])
def test_invalid_connection_error_type(value):
    with pytest.raises(TypeError):
        EvidenceCollection(http_status=None, connection_error=value)
