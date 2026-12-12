"""واجهة ثابتة لدمج محرك الفحص مع Flask."""

import inspect

import security_scanner.report as _scanner_report

_scan_target = _scanner_report.scan_target


class ScannerOptionUnavailable(RuntimeError):
    """Raised when the installed scanner engine does not expose an API option."""


def _supported_keywords():
    try:
        parameters = inspect.signature(_scan_target).parameters.values()
    except (TypeError, ValueError):
        return set()
    names = {
        parameter.name for parameter in parameters
        if parameter.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    }
    if any(parameter.kind is inspect.Parameter.VAR_KEYWORD for parameter in parameters):
        names.add("*")
    return names


def validate_scan_options(
    *,
    include_expanded_checks: bool = False,
    authorization_confirmed: bool = False,
    include_assessment_v1: bool = False,
    check_ids: list[str] | tuple[str, ...] | None = None,
) -> None:
    """Validate options and engine capabilities before DNS or network activity."""
    for name, value in (
        ("include_expanded_checks", include_expanded_checks),
        ("authorization_confirmed", authorization_confirmed),
        ("include_assessment_v1", include_assessment_v1),
    ):
        if type(value) is not bool:
            raise TypeError(f"{name} must be a bool")

    if check_ids is not None:
        if not isinstance(check_ids, (list, tuple)):
            raise TypeError("check_ids must be a list or tuple")
        if not check_ids:
            raise ValueError("check_ids must not be empty")
        if any(not isinstance(item, str) or not item.strip() for item in check_ids):
            raise TypeError("each check ID must be a non-empty string")
        if any(item != item.strip() for item in check_ids):
            raise ValueError("check IDs must not contain surrounding whitespace")
        if len(check_ids) > 30:
            raise ValueError("check_ids exceeds the supported selection limit")
        if authorization_confirmed is not True:
            raise PermissionError("Explicit authorization required for selected checks")

    if include_expanded_checks and authorization_confirmed is not True:
        raise PermissionError("Explicit authorization required for expanded checks")
    if check_ids is not None and include_expanded_checks:
        raise ValueError("Selected checks cannot be combined with expanded checks")

    supported = _supported_keywords()
    accepts_any = "*" in supported

    def require_option(option):
        if not accepts_any and option not in supported:
            raise ScannerOptionUnavailable(
                f"The installed scanner does not support {option}."
            )

    if include_expanded_checks:
        require_option("include_expanded_checks")
    if include_assessment_v1:
        require_option("include_assessment_v1")
    if check_ids is not None:
        require_option("check_ids")
        normalizer = getattr(_scanner_report, "normalize_execution_selection", None)
        if not callable(normalizer):
            raise ScannerOptionUnavailable(
                "The installed scanner does not expose selected-check validation."
            )
        normalizer(check_ids)


def scan_target(
    target_url: str,
    resolved_target=None,
    deadline: float | None = None,
    include_expanded_checks: bool = False,
    authorization_confirmed: bool = False,
    include_assessment_v1: bool = False,
    check_ids: list[str] | tuple[str, ...] | None = None,
) -> dict:
    """Forward validated API options while preserving compatibility with older engines."""
    validate_scan_options(
        include_expanded_checks=include_expanded_checks,
        authorization_confirmed=authorization_confirmed,
        include_assessment_v1=include_assessment_v1,
        check_ids=check_ids,
    )

    supported = _supported_keywords()
    accepts_any = "*" in supported
    kwargs = {}
    if resolved_target is not None:
        kwargs["resolved_target"] = resolved_target
    if deadline is not None:
        kwargs["deadline"] = deadline

    if include_expanded_checks:
        kwargs["include_expanded_checks"] = True
        if accepts_any or "authorization_confirmed" in supported:
            kwargs["authorization_confirmed"] = True

    if include_assessment_v1:
        kwargs["include_assessment_v1"] = True
    if check_ids is not None:
        kwargs["check_ids"] = list(check_ids)
        if accepts_any or "authorization_confirmed" in supported:
            kwargs["authorization_confirmed"] = True

    return _scan_target(target_url, **kwargs)
