"""Discover restricted GET reflection candidates from existing HTML.

No network requests; no raw field values retained.
"""
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from .active_reflection_probe import build_reflection_url
from .input_surface import _same_https_origin

_MARKER = "CSCAN_ABC123DEF456"
_MAX_CANDIDATES = 4


@dataclass(frozen=True)
class ReflectionCandidate:
    path: str
    parameter: str
    source: str


def _query_parameter(query):
    if not query or len(query) > 128:
        return None
    try:
        pairs = parse_qsl(
            query, keep_blank_values=True, max_num_fields=2
        )
    except ValueError:
        return None
    if len(pairs) != 1:
        return None
    name, value = pairs[0]
    return name if len(value) <= 32 else None


def _candidate(base_url, path, parameter, source):
    if not isinstance(parameter, str):
        return None

    netloc = urlsplit(base_url).netloc
    template = urlunsplit(
        ("https", netloc, path, f"{parameter}=test", "")
    )

    try:
        build_reflection_url(template, _MARKER)
    except (ValueError, TypeError):
        return None

    return ReflectionCandidate(path, parameter, source)


class _CandidateParser(HTMLParser):
    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.items = []
        self.form = None
        self.invalid = False

    def _parts(self, link):
        if not _same_https_origin(self.base_url, link):
            return None

        try:
            parsed = urlsplit(urljoin(self.base_url, link))
        except (ValueError, TypeError):
            return None

        return None if parsed.fragment else parsed

    def handle_starttag(self, tag, attributes):
        names = [key for key, _ in attributes]

        if len(names) != len(set(names)):
            self.invalid = True
            return

        attrs = dict(attributes)

        if tag == "base":
            self.invalid = True

        elif tag == "form":
            if self.form is not None:
                self.invalid = True
                return

            action = attrs.get("action") or ""
            method = (attrs.get("method") or "get").strip().lower()
            parsed = self._parts(action)

            allowed = (
                method == "get"
                and parsed is not None
                and not parsed.query
            )

            self.form = {
                "path": (parsed.path or "/") if parsed else "",
                "allowed": allowed,
                "names": [],
                "blocked": False,
            }

        elif tag in ("input", "select", "textarea", "button"):
            if self.form is None:
                return

            if any(
                key in attrs
                for key in ("formaction", "formmethod", "form")
            ):
                self.form["blocked"] = True

            kind = (attrs.get("type") or "text").strip().lower()
            name = attrs.get("name")

            excluded_types = {
                "hidden", "password", "file", "submit",
                "reset", "button", "image", "checkbox", "radio",
            }

            if kind in excluded_types:
                if name:
                    self.form["blocked"] = True
            elif name:
                self.form["names"].append(name)

        elif tag == "a":
            href = attrs.get("href")
            if not href:
                return

            parsed = self._parts(href)
            if parsed is None:
                return

            name = _query_parameter(parsed.query)
            if name is None:
                return

            item = _candidate(
                self.base_url,
                parsed.path or "/",
                name,
                "link",
            )
            if item:
                self.items.append(item)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag == "form":
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag != "form":
            return

        if self.form is None:
            self.invalid = True
            return

        data = self.form
        self.form = None

        if (
            data["allowed"]
            and not data["blocked"]
            and len(data["names"]) == 1
        ):
            item = _candidate(
                self.base_url,
                data["path"],
                data["names"][0],
                "get_form",
            )
            if item:
                self.items.append(item)


def discover_reflection_candidates(
    sample, *, url, status, media_type, complete
):
    """Return up to four path/parameter pairs, never field values."""

    if (
        type(status) is not int
        or status != 200
        or media_type != "text/html"
        or complete is not True
        or not isinstance(sample, bytes)
        or not 0 < len(sample) <= 16384
        or not isinstance(url, str)
        or len(url) > 2048
        or not _same_https_origin(url, "")
    ):
        return ()

    try:
        html = sample.decode("utf-8", "strict")
        if "\x00" in html:
            return ()

        original = urlsplit(url)
        if original.fragment:
            return ()

        observer = _CandidateParser(url)

        name = _query_parameter(original.query)
        if name:
            item = _candidate(
                url, original.path or "/", name, "target_url"
            )
            if item:
                observer.items.append(item)

        observer.feed(html)
        observer.close()

        if observer.invalid or observer.form is not None:
            return ()

        unique = tuple(dict.fromkeys(observer.items))
        return (
            unique
            if len(unique) <= _MAX_CANDIDATES
            else ()
        )

    except (ValueError, TypeError, UnicodeError):
        return ()
