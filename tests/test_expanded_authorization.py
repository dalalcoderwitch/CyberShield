from unittest.mock import patch

import pytest

from security_scanner.report import scan_target


@pytest.mark.parametrize("assessment", [True, False])
@pytest.mark.parametrize("active", [True, False])
def test_expanded_requires_explicit_authorization(assessment, active):
    with (
        patch("security_scanner.report._safe_get_response") as http,
        patch("security_scanner.report.resolve_target_with_status") as dns,
        patch("security_scanner.report._collect_disclosure_evidence") as disclosure,
    ):
        with pytest.raises(PermissionError):
            scan_target(
                "https://example.com",
                include_expanded_checks=True,
                include_active_reflection=active,
                include_assessment_v1=assessment,
                authorization_confirmed=False,
            )

        http.assert_not_called()
        dns.assert_not_called()
        disclosure.assert_not_called()


@pytest.mark.parametrize("value", [None, 1, "true", []])
def test_expanded_rejects_non_boolean_authorization(value):
    with (
        patch("security_scanner.report._safe_get_response") as http,
        patch("security_scanner.report.resolve_target_with_status") as dns,
    ):
        with pytest.raises(TypeError):
            scan_target(
                "https://example.com",
                include_expanded_checks=True,
                authorization_confirmed=value,
            )

        http.assert_not_called()
        dns.assert_not_called()


def test_active_reflection_still_requires_expanded_mode():
    with patch("security_scanner.report._safe_get_response") as http:
        with pytest.raises(ValueError):
            scan_target(
                "https://example.com",
                include_expanded_checks=False,
                include_active_reflection=True,
                authorization_confirmed=True,
            )

        http.assert_not_called()
