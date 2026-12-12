"""واجهة ثابتة لدمج محرك الفحص مع Flask."""

import inspect

from security_scanner.report import scan_target as _scan_target


def scan_target(
    target_url: str,
    resolved_target=None,
    deadline: float | None = None,
    include_expanded_checks: bool = False,
    authorization_confirmed: bool = False,
) -> dict:
    """تمرير خيارات الفحص إلى محرك التقرير مع الحفاظ على التوافق السابق."""
    if type(include_expanded_checks) is not bool:
        raise TypeError("include_expanded_checks must be a bool")
    if type(authorization_confirmed) is not bool:
        raise TypeError("authorization_confirmed must be a bool")
    if include_expanded_checks and authorization_confirmed is not True:
        raise PermissionError("Explicit authorization required for expanded checks")

    kwargs = {}
    if resolved_target is not None:
        kwargs["resolved_target"] = resolved_target
    if deadline is not None:
        kwargs["deadline"] = deadline
    if include_expanded_checks:
        kwargs["include_expanded_checks"] = True
        # Older scanner revisions do not expose the authorization keyword.
        # The adapter enforces explicit authorization before reaching them.
        try:
            parameters = inspect.signature(_scan_target).parameters.values()
            supports_authorization = any(
                parameter.name == "authorization_confirmed"
                or parameter.kind is inspect.Parameter.VAR_KEYWORD
                for parameter in parameters
            )
        except (TypeError, ValueError):
            supports_authorization = False
        if supports_authorization:
            kwargs["authorization_confirmed"] = True

    return _scan_target(target_url, **kwargs)
