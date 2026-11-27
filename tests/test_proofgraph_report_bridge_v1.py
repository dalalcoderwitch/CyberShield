import inspect
import json

from security_scanner.report import (
    _build_optional_proofgraph,
    scan_target,
)
from security_scanner.checks.reflection_workflow import (
    ReflectionWorkflowResult,
)


def observed():
    return ReflectionWorkflowResult(
        state="reflected",
        contexts=("script_code",),
        candidate_source="get_form",
        http_status=200,
    )


def test_reflection_creates_investigation():
    data = _build_optional_proofgraph(observed())

    assert data is not None
    assert data["outcome"] == "reflection_observed"
    assert len(data["proof_graph"]["nodes"]) == 5


def test_xss_remains_unverified():
    data = _build_optional_proofgraph(observed())

    assert data["vulnerability_confirmed"] is False
    assert data["xss_verification"] == "not_verified"


def test_nonreflection_is_not_safety_proof():
    item = ReflectionWorkflowResult(
        state="not_reflected",
        contexts=(),
        candidate_source="get_form",
        http_status=200,
    )

    data = _build_optional_proofgraph(item)

    assert data["outcome"] == "reflection_not_observed"
    assert data["vulnerability_confirmed"] is False


def test_missing_observation_is_omitted():
    assert _build_optional_proofgraph(None) is None


def test_partial_http_response_is_omitted():
    item = ReflectionWorkflowResult(
        state="reflected",
        contexts=("script_code",),
        candidate_source="get_form",
        http_status=206,
    )

    assert _build_optional_proofgraph(item) is None


def test_untrusted_context_is_omitted():
    item = ReflectionWorkflowResult(
        state="reflected",
        contexts=("UNKNOWN_CONTEXT",),
        candidate_source="get_form",
        http_status=200,
    )

    assert _build_optional_proofgraph(item) is None


def test_raw_probe_values_are_not_serialized():
    class ExtendedObservation:
        state = "reflected"
        contexts = ("script_code",)
        candidate_source = "get_form"
        http_status = 200
        marker = "PRIVATE_MARKER_X"
        response_body = "PRIVATE_BODY_Y"

    data = _build_optional_proofgraph(
        ExtendedObservation()
    )
    text = json.dumps(data)

    assert "PRIVATE_MARKER_X" not in text
    assert "PRIVATE_BODY_Y" not in text


def test_active_reflection_is_disabled_by_default():
    signature = inspect.signature(scan_target)

    assert (
        signature.parameters[
            "include_active_reflection"
        ].default is False
    )
