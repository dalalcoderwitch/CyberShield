"""Classify harmless marker reflection in an existing bounded HTML sample."""

from dataclasses import dataclass
from html.parser import HTMLParser
import re


_MARKER = re.compile(r"CSCAN_[A-Za-z0-9]{12,32}\Z")


@dataclass(frozen=True)
class ReflectionEvidence:
    state: str = "inconclusive"
    contexts: tuple[str, ...] = ()


class _Observer(HTMLParser):
    def __init__(self, marker):
        super().__init__(convert_charrefs=True)
        self.marker = marker
        self.contexts = set()
        self.script_role = None
        self.in_style = False

    def handle_starttag(self, tag, attrs):
        for _, value in attrs:
            if isinstance(value, str) and self.marker in value:
                self.contexts.add("attribute")

        if tag == "script":
            attributes = dict(attrs)
            kind = (attributes.get("type") or "").strip().lower()
            self.script_role = (
                "script_code"
                if kind in (
                    "",
                    "module",
                    "text/javascript",
                    "application/javascript",
                )
                else "script_data"
            )

        elif tag == "style":
            self.in_style = True

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "script":
            self.script_role = None
        elif tag == "style":
            self.in_style = False

    def handle_data(self, data):
        if self.marker not in data:
            return

        if self.script_role is not None:
            context = self.script_role
        elif self.in_style:
            context = "style_text"
        else:
            context = "html_text"

        self.contexts.add(context)

    def handle_comment(self, data):
        if self.marker in data:
            self.contexts.add("comment")


def inspect_reflection(
    sample, *, marker, status, media_type, complete
):
    """Return context categories only, never raw marker or HTML."""

    if not isinstance(marker, str) or not _MARKER.fullmatch(marker):
        raise ValueError("Expected a bounded harmless CSCAN marker")

    if (
        type(status) is not int
        or status < 200
        or status >= 300
        or status == 206
        or media_type != "text/html"
        or complete is not True
        or not isinstance(sample, bytes)
        or not 0 < len(sample) <= 20480
    ):
        return ReflectionEvidence()

    try:
        html = sample.decode("utf-8", "strict")

        if "\x00" in html:
            return ReflectionEvidence()

        parser = _Observer(marker)
        parser.feed(html)
        parser.close()

        if parser.script_role is not None or parser.in_style:
            return ReflectionEvidence()

        if not parser.contexts:
            return ReflectionEvidence(state="not_reflected")

        return ReflectionEvidence(
            state="reflected",
            contexts=tuple(sorted(parser.contexts)),
        )

    except Exception:
        return ReflectionEvidence()
