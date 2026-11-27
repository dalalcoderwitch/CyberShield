
import pytest

from security_scanner.checks.result import CheckResult


def make_finding(**overrides):
    data = {
        "check_id": "test_security_check",
        "title": "Security check",
        "status": "warning",
        "severity": "high",
        "confidence": "high",
        "evidence": "A security-related condition was detected.",
        "explanation": "Test evidence for classification.",
        "recommendation": "Review and remediate the condition.",
        "limitations": (),
        "finding_type": "vulnerability",
        "verification": "confirmed",
    }
    data.update(overrides)
    return CheckResult(**data)


def test_confirmed_vulnerability_is_accepted():
    finding = make_finding()

    assert finding.finding_type == "vulnerability"
    assert finding.verification == "confirmed"
    assert finding.status == "warning"


@pytest.mark.parametrize(
    "status",
    ["passed", "error", "skipped", "not_verified"],
)
def test_vulnerability_cannot_use_incompatible_status(status):
    with pytest.raises(ValueError):
        make_finding(status=status)


@pytest.mark.parametrize(
    "verification",
    [None, "potential", "inconclusive", "not_applicable"],
)
def test_vulnerability_requires_confirmation(verification):
    with pytest.raises(ValueError):
        make_finding(verification=verification)


def test_operational_error_uses_error_status():
    finding = make_finding(
        status="error",
        finding_type="operational_error",
        verification="inconclusive",
    )

    assert finding.status == "error"


def test_operational_error_cannot_be_reported_as_vulnerability():
    with pytest.raises(ValueError):
        make_finding(
            status="warning",
            finding_type="operational_error",
            verification="inconclusive",
        )


def test_confirmed_classification_is_serialized():
    finding = make_finding()

    data = finding.to_dict()

    assert data["finding_type"] == "vulnerability"
    assert data["verification"] == "confirmed"
    assert data["status"] == "warning"


def test_legacy_finding_serialization_is_preserved():
    finding = make_finding(
        finding_type=None,
        verification=None,
    )

    data = finding.to_dict()

    assert "finding_type" not in data
    assert "verification" not in data
    assert data["status"] == "warning"
