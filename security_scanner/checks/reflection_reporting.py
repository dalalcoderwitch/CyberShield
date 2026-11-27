"""Merge sanitized reflection observations into an existing XSS finding.

No networking, payload generation, or exploitability claims.
"""

from dataclasses import replace

from .result import CheckResult


CONTEXT_LABELS = {
    "html_text": "HTML text",
    "attribute": "HTML attribute",
    "script_code": "inline script",
    "script_data": "script data",
    "style_text": "style text",
    "comment": "HTML comment",
}


def merge_reflection_finding(finding, observation):
    if not isinstance(finding, CheckResult):
        raise TypeError("Expected a CheckResult")

    if finding.check_id != "xss_passive_indicators":
        raise ValueError("Only the XSS finding can be updated")

    if observation is None:
        return finding

    if getattr(observation, "state", None) != "reflected":
        return finding

    status = getattr(observation, "http_status", None)

    if type(status) is not int or not 200 <= status < 300:
        return finding

    if status == 206:
        return finding

    contexts = getattr(observation, "contexts", None)

    if not isinstance(contexts, (tuple, list)):
        return finding

    if (
        not contexts
        or len(contexts) > len(CONTEXT_LABELS)
        or any(
            not isinstance(value, str)
            or value not in CONTEXT_LABELS
            for value in contexts
        )
    ):
        return finding

    labels = tuple(
        CONTEXT_LABELS[value]
        for value in dict.fromkeys(contexts)
    )

    context_description = ", ".join(labels)

    return replace(
        finding,
        status="warning",
        severity=(
            "low"
            if finding.severity == "info"
            else finding.severity
        ),
        evidence=(
            finding.evidence
            + " A harmless unique marker was reflected in: "
            + context_description
            + "."
        ),
        explanation=(
            finding.explanation
            + " Input reflection was observed, but "
            "JavaScript execution and XSS exploitability "
            "were not established."
        ),
        limitations=tuple(finding.limitations) + (
            "Reflection observation only; not a confirmed XSS vulnerability.",
            "The marker probe does not test JavaScript execution.",
            "No raw response content or marker value is stored in this finding.",
        ),
    )
