"""Execution scope and authorization policy.

This module performs no network operations.
Authorization confirmation is a caller assertion, not proof of ownership.
"""

from dataclasses import dataclass

from .registry import CHECK_DEFINITIONS


ALL_CHECK_IDS = frozenset(
    definition.check_id for definition in CHECK_DEFINITIONS
)

SUPPLEMENTAL_DISCLOSURE_IDS = frozenset({
    "sensitive_file_exposure",
    "source_maps_exposure",
    "directory_listing",
})

DNS_ONLY_IDS = frozenset({
    "dns_spf",
    "dns_dmarc",
    "dnssec",
    "subdomain_takeover_indicators",
})


@dataclass(frozen=True)
class ExecutionPlan:
    check_ids: tuple[str, ...]
    supplemental_disclosure_ids: frozenset[str]
    dns_check_ids: frozenset[str]
    authorization_required: bool


def build_execution_plan(
    check_ids,
    *,
    authorization_confirmed=False,
):
    if type(authorization_confirmed) is not bool:
        raise TypeError("Authorization must be a bool")

    if not isinstance(check_ids, (list, tuple)):
        raise TypeError("Check IDs must be a list or tuple")

    if not check_ids:
        raise ValueError("At least one check is required")

    if any(type(item) is not str for item in check_ids):
        raise TypeError("Every check ID must be a string")

    selected = frozenset(check_ids)

    if selected - ALL_CHECK_IDS:
        raise ValueError("Unknown check ID")

    supplemental = selected & SUPPLEMENTAL_DISCLOSURE_IDS

    if supplemental and not authorization_confirmed:
        raise PermissionError("Explicit authorization required")

    return ExecutionPlan(
        check_ids=tuple(
            definition.check_id
            for definition in CHECK_DEFINITIONS
            if definition.check_id in selected
        ),
        supplemental_disclosure_ids=supplemental,
        dns_check_ids=selected & DNS_ONLY_IDS,
        authorization_required=bool(supplemental),
    )
