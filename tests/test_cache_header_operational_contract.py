
import pytest

from security_scanner.checks.base import CheckDefinition
from security_scanner.checks import registry
from security_scanner.checks.cache_checks import CacheSecurityEvaluator
from security_scanner.checks.header_checks import (
    ReferrerPolicyEvaluator,
    PermissionsPolicyEvaluator,
)
from security_scanner.checks.evidence import EvidenceCollection


def definitions():
    result = {}
    for obj in vars(registry).values():
        if isinstance(obj, (tuple, list)):
            for item in obj:
                if isinstance(item, CheckDefinition):
                    result[item.check_id] = item
    return result


@pytest.mark.parametrize("check_id,factory", [
    ("cache_security", CacheSecurityEvaluator),
    ("header_referrer_policy", ReferrerPolicyEvaluator),
    ("header_permissions_policy", PermissionsPolicyEvaluator),
])
@pytest.mark.parametrize("error,expected", [
    ("timeout", "error"),
    ("connection", "error"),
    ("dns_timeout", "error"),
    ("dns_capacity", "error"),
    ("dns_error", "error"),
    ("internal", "error"),
    (None, "not_verified"),
    ("tls", "not_verified"),
])
def test_operational_failure_is_distinct_from_missing_evidence(
    check_id, factory, error, expected,
):
    result = factory(definitions()[check_id]).evaluate(
        EvidenceCollection(
            http_status=None,
            connection_error=error,
        )
    )
    assert result.status == expected
    assert result.title != check_id
    assert result.severity == "info"
    assert result.confidence == "low"


def test_permissions_policy_scope_is_preserved():
    from security_scanner.assessment import _header_decision

    cid = "header_permissions_policy"
    result = PermissionsPolicyEvaluator(
        definitions()[cid]
    ).evaluate(EvidenceCollection(
        http_status=200,
        _headers={"permissions-policy": "geolocation=()"},
    ))

    assert result.status == "warning"
    assert result.severity == "info"

    assert _header_decision(
        cid, {"permissions-policy": "geolocation=()"}
    ) == (
        "completed", "PASS", "geolocation_explicitly_disabled"
    )
