import json
from dataclasses import FrozenInstanceError
from types import SimpleNamespace

import pytest

from security_scanner.checks.proofgraph import (
    ProofGraph,
    ProofLink,
    ProofNode,
    build_reflection_proofgraph,
)


def observation(
    state="reflected",
    contexts=("script_code",),
    status=200,
    source="get_form",
):
    return SimpleNamespace(
        state=state,
        contexts=contexts,
        http_status=status,
        candidate_source=source,
    )


def nodes_by_id(graph):
    return {
        node.node_id: node
        for node in graph.nodes
    }


def test_reflection_creates_evidence_graph():
    graph = build_reflection_proofgraph(observation())
    nodes = nodes_by_id(graph)

    assert len(graph.nodes) == 5
    assert len(graph.links) == 4
    assert graph.outcome == "reflection_observed"
    assert nodes["input_discovery"].state == "observed"
    assert nodes["reflection_probe"].state == "observed"
    assert nodes["context_classification"].contexts == (
        "script_code",
    )


def test_reflection_does_not_confirm_xss():
    graph = build_reflection_proofgraph(observation())
    nodes = nodes_by_id(graph)

    assert graph.xss_verification == "not_verified"
    assert nodes["encoding_review"].state == "not_verified"
    assert (
        nodes["execution_verification"].state
        == "not_verified"
    )


def test_no_reflection_does_not_claim_safe_site():
    graph = build_reflection_proofgraph(
        observation(
            state="not_reflected",
            contexts=(),
        )
    )
    nodes = nodes_by_id(graph)

    assert graph.outcome == "reflection_not_observed"
    assert nodes["reflection_probe"].state == "not_observed"
    assert nodes["execution_verification"].state == "not_verified"


def test_missing_observation_fails_closed():
    graph = build_reflection_proofgraph(None)

    assert graph.outcome == "insufficient_evidence"
    assert all(
        node.state == "not_verified"
        for node in graph.nodes
    )


def test_partial_http_response_not_accepted():
    graph = build_reflection_proofgraph(
        observation(status=206)
    )

    assert graph.outcome == "insufficient_evidence"


def test_untrusted_context_is_not_copied():
    graph = build_reflection_proofgraph(
        observation(
            contexts=("script_code", "SECRET_PAYLOAD"),
        )
    )
    serialized = json.dumps(graph.to_dict())

    assert graph.outcome == "insufficient_evidence"
    assert "SECRET_PAYLOAD" not in serialized


def test_untrusted_source_is_rejected():
    graph = build_reflection_proofgraph(
        observation(source="untrusted_external_value")
    )

    assert graph.outcome == "insufficient_evidence"


def test_raw_payload_is_not_stored():
    item = observation()
    item.marker = "RAW_MARKER_SECRET"
    item.body = "RAW_RESPONSE_SECRET"

    graph = build_reflection_proofgraph(item)
    serialized = json.dumps(graph.to_dict())

    assert "RAW_MARKER_SECRET" not in serialized
    assert "RAW_RESPONSE_SECRET" not in serialized


def test_graph_is_deterministic_and_json_serializable():
    left = build_reflection_proofgraph(observation())
    right = build_reflection_proofgraph(observation())

    assert left.to_dict() == right.to_dict()
    assert len(json.dumps(left.to_dict())) < 4096


def test_graph_nodes_are_immutable():
    graph = build_reflection_proofgraph(observation())

    with pytest.raises(FrozenInstanceError):
        graph.nodes[0].state = "confirmed"


def test_invalid_graph_link_is_rejected():
    with pytest.raises(ValueError):
        ProofGraph(
            check_id="xss_passive_indicators",
            outcome="insufficient_evidence",
            xss_verification="not_verified",
            nodes=(
                ProofNode(
                    "input_discovery",
                    "Input discovery",
                    "not_verified",
                    "No evidence.",
                ),
            ),
            links=(
                ProofLink(
                    "input_discovery",
                    "missing_node",
                    "precedes",
                ),
            ),
        )
