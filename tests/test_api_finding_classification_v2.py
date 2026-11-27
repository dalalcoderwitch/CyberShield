
import pytest

import backend.app as api_module
from security_scanner.checks.result import CheckResult


@pytest.mark.parametrize(
    ("status", "finding_type", "verification"),
    [
        ("warning", "vulnerability", "confirmed"),
        ("not_verified", None, None),
    ],
)
def test_api_preserves_finding_classification(
    monkeypatch,
    status,
    finding_type,
    verification,
):
    app = api_module.create_app()
    client = app.test_client()

    finding = CheckResult(
        check_id="sensitive_file_exposure",
        title="Sensitive file exposure",
        status=status,
        severity="high" if status == "warning" else "info",
        confidence="high" if status == "warning" else "low",
        evidence="Sanitized test evidence.",
        explanation="Controlled API test.",
        recommendation="Review public file access.",
        limitations=("Test data only.",),
        finding_type=finding_type,
        verification=verification,
    )

    observed = {}

    def fake_scan_target(target_url, **kwargs):
        observed["target_url"] = target_url
        observed["options"] = kwargs
        return {
            "status": "completed",
            "findings": [finding.to_dict()],
        }

    monkeypatch.setattr(
        api_module,
        "resolve_target",
        lambda url, deadline=None: object(),
    )
    monkeypatch.setattr(
        api_module,
        "scan_target",
        fake_scan_target,
    )

    response = client.post(
        "/api/v1/scan",
        json={
            "target_url": "https://example.com",
            "authorization_confirmed": True,
            "include_expanded_checks": True,
        },
    )

    assert response.status_code == 200
    assert observed["target_url"] == "https://example.com"
    assert observed["options"]["include_expanded_checks"] is True

    result = response.get_json()["findings"][0]
    assert result["status"] == status

    if finding_type is not None:
        assert result["finding_type"] == finding_type
        assert result["verification"] == verification
    else:
        assert "finding_type" not in result
        assert "verification" not in result
