from types import SimpleNamespace

import pytest

from security_scanner.checks.result import CheckResult
from security_scanner.checks.reflection_reporting import (
    merge_reflection_finding,
)


def base_finding(status="not_verified"):
    return CheckResult(
        check_id="xss_passive_indicators",
        title="XSS passive indicators",
        status=status,
        severity="low" if status == "warning" else "info",
        confidence="low",
        evidence="Existing passive observation.",
        explanation="No exploitability proof.",
        recommendation="Review output encoding.",
        limitations=("Passive analysis is incomplete.",),
    )


def observation(
    state="reflected",
    contexts=("script_code",),
    http_status=200,
):
    return SimpleNamespace(
        state=state,
        contexts=contexts,
        http_status=http_status,
        candidate_source="get_form",
    )


def test_reflection_updates_existing_finding():
    result = merge_reflection_finding(
        base_finding(),
        observation(),
    )

    assert result.check_id == "xss_passive_indicators"
    assert result.status == "warning"
    assert result.severity == "low"
    assert "inline script" in result.evidence
    assert "not established" in result.explanation


def test_reflection_does_not_claim_confirmed_xss():
    result = merge_reflection_finding(
        base_finding(),
        observation(),
    )

    data = result.to_dict()

    assert data["check_id"] == "xss_passive_indicators"
    assert data.get("finding_type") != "vulnerability"
    assert data.get("verification") != "confirmed"
    assert "not a confirmed XSS" in " ".join(
        data["limitations"]
    )


def test_no_reflection_preserves_original_finding():
    original = base_finding()

    assert merge_reflection_finding(
        original, observation(state="not_reflected")
    ) is original

    assert merge_reflection_finding(original, None) is original


def test_incomplete_response_cannot_upgrade_finding():
    original = base_finding()

    assert merge_reflection_finding(
        original, observation(http_status=206)
    ) is original


def test_untrusted_context_is_never_copied():
    original = base_finding()
    unsafe = observation(
        contexts=("script_code", "RAW_SECRET_VALUE"),
    )

    assert merge_reflection_finding(original, unsafe) is original


def test_existing_passive_warning_is_not_discarded():
    result = merge_reflection_finding(
        base_finding(status="warning"),
        observation(contexts=("html_text",)),
    )

    assert result.status == "warning"
    assert "Existing passive observation." in result.evidence
    assert "HTML text" in result.evidence


def test_other_checks_cannot_be_modified():
    other = base_finding()
    from dataclasses import replace

    other = replace(
        other,
        check_id="sqli_passive_indicators",
    )

    with pytest.raises(ValueError):
        merge_reflection_finding(other, observation())
