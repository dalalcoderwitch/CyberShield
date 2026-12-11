'''Bounded, privacy-preserving disclosure diagnostic events.'''

import logging
import json

_LOGGER = logging.getLogger("security_scanner.disclosure_diagnostics")

_GROUPS = frozenset({
    "sensitive_files",
    "directory_listing",
    "source_maps",
    "public_security_files",
})

_ERRORS = frozenset({
    "timeout", "connection", "internal",
    "invalid", "not_allowed", "dns_error",
    "dns_timeout", "dns_capacity",
})

MAX_EVENTS = 13


class DisclosureDiagnostics:
    '''Per-collection diagnostic budget; no raw response data.'''

    def __init__(self):
        self._count = 0

    @property
    def event_count(self):
        return self._count

    def record(self, group, observation):
        if self._count >= MAX_EVENTS:
            return False

        if type(group) is not str or group not in _GROUPS:
            return False

        if type(observation) is not dict:
            return False

        status = observation.get("status")
        error = observation.get("error")
        attempted = observation.get("attempted")
        complete = observation.get("complete")

        event = {
            "schema_version": "1.0",
            "group": group,
            "sequence": self._count + 1,
            "http_status": (
                status if type(status) is int
                and 100 <= status <= 599 else None
            ),
            "error": (
                error if type(error) is str
                and error in _ERRORS
                else None if error is None else "unknown"
            ),
            "attempted": (
                attempted if type(attempted) is bool else None
            ),
            "complete": (
                complete if type(complete) is bool else None
            ),
        }

        self._count += 1

        try:
            _LOGGER.debug(
                "%s",
                json.dumps(
                    event, sort_keys=True,
                    separators=(",", ":"), allow_nan=False,
                ),
            )
        except Exception:
            # Diagnostics must not alter the scanner verdict.
            return False

        return True
