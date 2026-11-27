"""Bounded inventory of input surfaces in an existing HTML response."""

from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit


@dataclass(frozen=True)
class InputSurfaceEvidence:
    state: str = "inconclusive"
    url_query_fields: int = 0
    get_forms: int = 0
    post_forms: int = 0
    named_controls: int = 0
    query_links: int = 0
    excluded_forms: int = 0


def _same_https_origin(base_url, candidate):
    if not isinstance(candidate, str) or len(candidate) > 2048:
        return False
    if "\\" in candidate or any(
        ord(c) < 32 or ord(c) == 127 for c in candidate
    ):
        return False

    try:
        base = urlsplit(base_url)
        dest = urlsplit(urljoin(base_url, candidate))

        if not base.hostname or not dest.hostname:
            return False

        a = base.hostname.encode("idna").decode("ascii").rstrip(".").lower()
        b = dest.hostname.encode("idna").decode("ascii").rstrip(".").lower()

        return (
            base.scheme == dest.scheme == "https"
            and base.port in (None, 443)
            and dest.port in (None, 443)
            and base.username is None
            and base.password is None
            and dest.username is None
            and dest.password is None
            and a == b
        )
    except (ValueError, UnicodeError, TypeError):
        return False


class _InputObserver(HTMLParser):
    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.inside_form = False
        self.accepted_form = False
        self.unsupported = False
        self.get_forms = 0
        self.post_forms = 0
        self.named_controls = 0
        self.query_links = 0
        self.excluded_forms = 0

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)

        if tag == "base" and attrs.get("href") is not None:
            self.unsupported = True

        elif tag == "form":
            if self.inside_form:
                self.unsupported = True

            self.inside_form = True
            method = (attrs.get("method") or "get").strip().lower()
            action = attrs.get("action") or ""

            self.accepted_form = (
                method in ("get", "post")
                and _same_https_origin(self.base_url, action)
            )

            if not self.accepted_form:
                self.excluded_forms += 1
            elif method == "get":
                self.get_forms += 1
            else:
                self.post_forms += 1

        elif tag in ("input", "select", "textarea", "button"):
            if (
                self.inside_form
                and self.accepted_form
                and attrs.get("name")
            ):
                self.named_controls += 1

            if (
                attrs.get("formaction") is not None
                or attrs.get("formmethod") is not None
            ):
                self.unsupported = True

        elif tag == "a":
            href = attrs.get("href")

            if href and _same_https_origin(self.base_url, href):
                resolved = urlsplit(urljoin(self.base_url, href))
                if resolved.query:
                    self.query_links += 1

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside_form = False
            self.accepted_form = False


def inspect_input_surface(
    sample, *, url, status, media_type, complete
):
    """Count candidate inputs without requests or retained raw values."""

    if (
        type(status) is not int
        or not 200 <= status < 300
        or status == 206
        or media_type != "text/html"
        or complete is not True
        or not isinstance(sample, bytes)
        or not 0 < len(sample) <= 16384
        or not isinstance(url, str)
        or len(url) > 2048
        or not _same_https_origin(url, "")
    ):
        return InputSurfaceEvidence()

    try:
        html = sample.decode("utf-8", "strict")

        if "\x00" in html:
            return InputSurfaceEvidence()

        observer = _InputObserver(url)
        observer.feed(html)
        observer.close()

        query = urlsplit(url).query
        query_count = sum(
            bool(piece) for piece in query.split("&")
        )

        values = (
            query_count,
            observer.get_forms,
            observer.post_forms,
            observer.named_controls,
            observer.query_links,
            observer.excluded_forms,
        )

        if (
            observer.unsupported
            or observer.inside_form
            or any(n > 64 for n in values)
        ):
            return InputSurfaceEvidence()

        return InputSurfaceEvidence(
            state="observed" if any(values) else "none_observed",
            url_query_fields=query_count,
            get_forms=observer.get_forms,
            post_forms=observer.post_forms,
            named_controls=observer.named_controls,
            query_links=observer.query_links,
            excluded_forms=observer.excluded_forms,
        )

    except (ValueError, UnicodeError):
        return InputSurfaceEvidence()
