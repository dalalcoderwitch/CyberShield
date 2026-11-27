"""Bounded observation of harmless apostrophe-marker encoding.

Offline only. No execution, network calls, or raw evidence storage.
An encoding observation never establishes XSS safety or exploitability.
"""

from collections import Counter
from dataclasses import dataclass
from html.parser import HTMLParser
import re


CATEGORIES = (
    "backslash_escaped",
    "javascript_unicode",
    "url_encoded",
    "html_entity",
    "raw_apostrophe",
    "other",
)

_MARKER = re.compile(r"CSCAN_[0-9A-F]{16}\Z")
_MAX_BYTES = 20480
_MAX_OCCURRENCES = 32


@dataclass(frozen=True)
class EncodingObservation:
    state: str = "inconclusive"
    occurrences: int = 0
    counts: tuple[tuple[str, int], ...] = ()

    def to_dict(self):
        values = dict(self.counts)
        return {
            "schema_version": "1.0",
            "state": self.state,
            "script_occurrences": self.occurrences,
            "encoding_categories": {
                name: values.get(name, 0)
                for name in CATEGORIES
            },
            "xss_verification": "not_verified",
            "vulnerability_confirmed": False,
            "limitations": [
                "Only a harmless apostrophe test character is examined.",
                "Encoding categories are observations, not safety verdicts.",
                "No JavaScript parsing or execution is performed.",
                "No raw marker, query value or HTML is retained.",
            ],
        }


def _classify_tail(tail):
    lower = tail.lower()

    if tail.startswith("\\'Z"):
        return "backslash_escaped"
    if lower.startswith(("\\u0027z", "\\x27z")):
        return "javascript_unicode"
    if lower.startswith("%27z"):
        return "url_encoded"
    if lower.startswith(("&#39;z", "&#x27;z", "&apos;z")):
        return "html_entity"
    if tail.startswith("'Z"):
        return "raw_apostrophe"
    return "other"


class _InlineScriptObserver(HTMLParser):
    def __init__(self, marker):
        super().__init__(convert_charrefs=False)
        self.marker = marker
        self.active = False
        self.counts = Counter()
        self.occurrences = 0

    def handle_starttag(self, tag, attrs):
        if tag != "script":
            return

        names = [name for name, _ in attrs]
        data = dict(attrs)
        kind = (data.get("type") or "").strip().lower()

        self.active = (
            "src" not in data
            and len(names) == len(set(names))
            and kind in (
                "",
                "text/javascript",
                "application/javascript",
                "module",
            )
        )

    def handle_endtag(self, tag):
        if tag == "script":
            self.active = False

    def handle_data(self, data):
        if not self.active:
            return

        start = 0

        while True:
            position = data.find(self.marker, start)
            if position < 0:
                return

            self.occurrences += 1

            if self.occurrences > _MAX_OCCURRENCES:
                return

            tail = data[position + len(self.marker):]
            category = _classify_tail(tail)
            self.counts[category] += 1

            start = position + len(self.marker)


def inspect_encoding_sample(
    sample,
    *,
    marker,
    status,
    media_type,
    complete,
):
    """Inspect an already captured complete HTML response.

    The test input is expected to contain marker + apostrophe + Z.
    Nothing in this function sends a request.
    """

    if (
        not isinstance(marker, str)
        or _MARKER.fullmatch(marker) is None
        or type(status) is not int
        or status != 200
        or media_type != "text/html"
        or complete is not True
        or not isinstance(sample, bytes)
        or not 0 < len(sample) <= _MAX_BYTES
    ):
        return EncodingObservation()

    try:
        html = sample.decode("utf-8", "strict")

        if "\x00" in html:
            return EncodingObservation()

        parser = _InlineScriptObserver(marker)
        parser.feed(html)
        parser.close()

        if (
            parser.active
            or parser.occurrences > _MAX_OCCURRENCES
        ):
            return EncodingObservation()

        if parser.occurrences == 0:
            return EncodingObservation(state="not_observed")

        return EncodingObservation(
            state="observed",
            occurrences=parser.occurrences,
            counts=tuple(sorted(parser.counts.items())),
        )

    except (UnicodeError, ValueError, TypeError):
        return EncodingObservation()
