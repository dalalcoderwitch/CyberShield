"""Conservative offline orchestration for one reflection candidate."""

from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .reflection_candidates import discover_reflection_candidates
from .active_reflection_probe import run_reflection_probe


@dataclass(frozen=True)
class ReflectionWorkflowResult:
    state: str
    contexts: tuple[str, ...] = ()
    candidate_source: str | None = None
    http_status: int | None = None


def _origin(url, *, root_only=False):
    if (
        not isinstance(url, str)
        or not url
        or len(url) > 2048
        or "\\" in url
        or any(ord(c) < 32 or ord(c) == 127 for c in url)
    ):
        raise ValueError("Invalid HTTPS origin")

    try:
        parsed = urlsplit(url)

        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.port not in (None, 443)
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise ValueError("Invalid HTTPS origin")

        if root_only and (
            parsed.path not in ("", "/")
            or parsed.query
        ):
            raise ValueError("Approved origin must be a root URL")

        host = (
            parsed.hostname.encode("idna")
            .decode("ascii")
            .lower()
            .rstrip(".")
        )

        if not host:
            raise ValueError("Invalid hostname")

        return host

    except (TypeError, UnicodeError, ValueError):
        raise ValueError("Invalid HTTPS origin") from None


def assess_reflection_candidate(
    sample,
    *,
    base_url,
    approved_origin,
    authorization_confirmed=False,
    status=200,
    media_type="text/html",
    complete=True,
    sender=None,
):
    """Choose exactly one permitted GET candidate.

    The sender is required and must be explicitly supplied.
    No default network client is used in this workflow.
    """

    if authorization_confirmed is not True:
        raise PermissionError("Explicit authorization required")

    if not callable(sender):
        raise ValueError("An explicit sender is required")

    approved_host = _origin(approved_origin, root_only=True)
    target_host = _origin(base_url)

    if approved_host != target_host:
        raise PermissionError("Target outside approved origin")

    if (
        status != 200
        or media_type != "text/html"
        or complete is not True
        or not isinstance(sample, bytes)
        or not 0 < len(sample) <= 16384
    ):
        return ReflectionWorkflowResult("inconclusive")

    candidates = discover_reflection_candidates(
        sample,
        url=base_url,
        status=status,
        media_type=media_type,
        complete=complete,
    )

    if not candidates:
        return ReflectionWorkflowResult("no_candidate")

    if len(candidates) != 1:
        return ReflectionWorkflowResult("requires_selection")

    candidate = candidates[0]
    base = urlsplit(base_url)

    template = urlunsplit((
        "https",
        base.netloc,
        candidate.path,
        f"{candidate.parameter}=test",
        "",
    ))

    result = run_reflection_probe(
        template,
        authorization_confirmed=True,
        sender=sender,
    )

    return ReflectionWorkflowResult(
        state=result.state,
        contexts=result.contexts,
        candidate_source=candidate.source,
        http_status=result.http_status,
    )
