import pytest

from security_scanner.checks.execution_policy import (
    ALL_CHECK_IDS,
    DNS_ONLY_IDS,
    SUPPLEMENTAL_DISCLOSURE_IDS,
    build_execution_plan,
)


def test_registry_contains_thirty_checks():
    assert len(ALL_CHECK_IDS) == 30


@pytest.mark.parametrize("check_id", sorted(ALL_CHECK_IDS))
def test_individual_check_plan(check_id):
    plan = build_execution_plan(
        [check_id],
        authorization_confirmed=True,
    )

    assert plan.check_ids == (check_id,)
    assert plan.supplemental_disclosure_ids == (
        {check_id} & SUPPLEMENTAL_DISCLOSURE_IDS
    )
    assert plan.dns_check_ids == (
        {check_id} & DNS_ONLY_IDS
    )


@pytest.mark.parametrize(
    "check_id",
    sorted(SUPPLEMENTAL_DISCLOSURE_IDS),
)
def test_supplemental_requires_authorization(check_id):
    with pytest.raises(PermissionError):
        build_execution_plan([check_id])


@pytest.mark.parametrize(
    "check_id",
    sorted(ALL_CHECK_IDS - SUPPLEMENTAL_DISCLOSURE_IDS),
)
def test_other_checks_do_not_require_supplemental_permission(check_id):
    plan = build_execution_plan([check_id])
    assert not plan.authorization_required


@pytest.mark.parametrize("value", [None, 1, "true", []])
def test_authorization_type_is_strict(value):
    with pytest.raises(TypeError):
        build_execution_plan(
            ["dns_spf"],
            authorization_confirmed=value,
        )


@pytest.mark.parametrize(
    "selection",
    [None, "dns_spf", {}, set(), [1], [None]],
)
def test_invalid_selection_type(selection):
    with pytest.raises(TypeError):
        build_execution_plan(selection)


@pytest.mark.parametrize(
    "selection",
    [[], (), ["unknown"], [""]],
)
def test_invalid_selection_value(selection):
    with pytest.raises(ValueError):
        build_execution_plan(selection)


def test_duplicate_ids_are_normalized():
    plan = build_execution_plan(
        ["dns_spf", "dns_spf"]
    )
    assert plan.check_ids == ("dns_spf",)


def test_all_thirty_can_be_planned():
    plan = build_execution_plan(
        sorted(ALL_CHECK_IDS),
        authorization_confirmed=True,
    )
    assert len(plan.check_ids) == 30
    assert set(plan.check_ids) == ALL_CHECK_IDS
    assert plan.supplemental_disclosure_ids == (
        SUPPLEMENTAL_DISCLOSURE_IDS
    )
    assert plan.dns_check_ids == DNS_ONLY_IDS


def test_mixed_selection_cannot_bypass_authorization():
    with pytest.raises(PermissionError):
        build_execution_plan([
            "dns_spf",
            "source_maps_exposure",
        ])


@pytest.mark.parametrize("value", [True, False])
def test_valid_boolean_authorization(value):
    plan = build_execution_plan(
        ["dns_spf"],
        authorization_confirmed=value,
    )
    assert plan.check_ids == ("dns_spf",)
    assert not plan.authorization_required
