from unittest.mock import patch

import pytest

from security_scanner.report import scan_target
from security_scanner.checks.execution_policy import (
    SUPPLEMENTAL_DISCLOSURE_IDS,
)


@pytest.mark.parametrize(
    "check_id",
    sorted(SUPPLEMENTAL_DISCLOSURE_IDS),
)
@pytest.mark.parametrize("assessment", [True, False])
def test_permission_checked_before_collection(check_id, assessment):
    with (
        patch("security_scanner.report.resolve_target_with_status") as dns,
        patch("security_scanner.report._safe_get_response") as http,
    ):
        with pytest.raises(PermissionError):
            scan_target(
                "https://example.com",
                check_ids=[check_id],
                include_assessment_v1=assessment,
                authorization_confirmed=False,
            )

        dns.assert_not_called()
        http.assert_not_called()


@pytest.mark.parametrize("check_id", sorted(SUPPLEMENTAL_DISCLOSURE_IDS))
def test_authorized_scope_is_accepted(check_id):
    from security_scanner.report import normalize_execution_selection

    assert normalize_execution_selection([check_id]) == {check_id}
