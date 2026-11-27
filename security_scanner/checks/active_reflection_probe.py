"""One explicitly authorized, bounded, harmless reflection probe."""

from dataclasses import dataclass
import re
import secrets
from urllib.parse import urlsplit, urlunsplit

from .reflection_evidence import inspect_reflection


_ALLOWED_PATHS = frozenset({
    "/", "/search", "/find", "/catalog/filter", "/catalog",
})
_QUERY = re.compile(
    r"(?:q|query|search|searchTerm|term|keyword|s|text)=[A-Za-z0-9_-]{0,32}\Z"
)


@dataclass(frozen=True)
class ActiveReflectionResult:
    state: str
    http_status: int | None
    contexts: tuple[str, ...] = ()


def build_reflection_url(url, marker):
    """Allow one harmless query field on an explicitly selected GET route."""

    if (
        not isinstance(url, str)
        or len(url) > 2048
        or "\\" in url
        or any(ord(char) < 32 or ord(char) == 127 for char in url)
    ):
        raise ValueError("Invalid probe URL")

    try:
        parsed = urlsplit(url)
        port = parsed.port
    except (ValueError, TypeError):
        raise ValueError("Invalid probe URL") from None

    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or parsed.path not in _ALLOWED_PATHS
        or not _QUERY.fullmatch(parsed.query)
        or not re.fullmatch(r"CSCAN_[A-Za-z0-9]{12,32}", marker)
    ):
        raise ValueError("Probe URL outside restricted policy")

    name = parsed.query.partition("=")[0]

    return urlunsplit((
        "https",
        parsed.netloc,
        parsed.path,
        f"{name}={marker}",
        "",
    ))


def run_reflection_probe(
    url, *, authorization_confirmed=False, sender=None
):
    """Perform at most one HTTPS GET using the existing safe scanner."""

    if authorization_confirmed is not True:
        raise PermissionError("Explicit authorization required")

    marker = "CSCAN_" + secrets.token_hex(8).upper()
    probe_url = build_reflection_url(url, marker)

    if sender is None:
        from security_scanner.scanner import _safe_get_response
        sender = _safe_get_response

    capture = {}

    try:
        status, _, error = sender(
            probe_url,
            disclosure_evidence_capture=capture,
        )

        if error is not None:
            return ActiveReflectionResult(
                state="inconclusive",
                http_status=None,
            )

        evidence = inspect_reflection(
            capture.get("sample", b""),
            marker=marker,
            status=status,
            media_type=capture.get("media_type", "unknown"),
            complete=capture.get("sample_complete", False),
        )

        return ActiveReflectionResult(
            state=evidence.state,
            http_status=status,
            contexts=evidence.contexts,
        )

    finally:
        capture.clear()
