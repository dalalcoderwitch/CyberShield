import pytest

from security_scanner.checks.dns_checks import (
    SPFEvidence, _MAX_TXT_RECORD_BYTES,
)


@pytest.mark.parametrize("records", [(), []])
def test_available_spf_requires_records(records):
    with pytest.raises(ValueError, match="requires records"):
        SPFEvidence("available", records)


@pytest.mark.parametrize("record", [
    "a" * (_MAX_TXT_RECORD_BYTES + 1),
    chr(233) * (_MAX_TXT_RECORD_BYTES // 2 + 1),
])
def test_spf_record_byte_limit(record):
    with pytest.raises(ValueError, match="configured limit"):
        SPFEvidence("available", (record,))


@pytest.mark.parametrize("record", [
    "a" * _MAX_TXT_RECORD_BYTES,
    chr(233) * (_MAX_TXT_RECORD_BYTES // 2),
    "v=spf1 -all",
    "v=spf1 ~all",
])
def test_bounded_spf_record_preserved(record):
    evidence = SPFEvidence("available", [record])
    assert evidence.records == (record,)


@pytest.mark.parametrize("state", [
    "no_spf", "name_not_found", "timeout",
    "dns_error", "dns_capacity", "invalid_target",
    "not_applicable", "oversized_response",
])
def test_nonavailable_spf_has_no_records(state):
    assert SPFEvidence(state).records == ()

    with pytest.raises(ValueError):
        SPFEvidence(state, ("v=spf1 -all",))
