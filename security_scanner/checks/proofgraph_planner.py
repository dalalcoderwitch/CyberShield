"""Evidence Gap Planner v1 for sanitized XSS proof graphs.

Deterministic, offline, bounded and non-executing.
No HTTP, exploit payloads, or raw evidence retention.
"""

from dataclasses import dataclass

from .proofgraph import ProofGraph


EXPECTED_NODES = (
    "input_discovery",
    "reflection_probe",
    "context_classification",
    "encoding_review",
    "execution_verification",
)

EXPECTED_STATES = {
    "reflection_observed": (
        "observed",
        "observed",
        "observed",
        "not_verified",
        "not_verified",
    ),
    "reflection_not_observed": (
        "observed",
        "not_observed",
        "not_verified",
        "not_verified",
        "not_verified",
    ),
    "insufficient_evidence": (
        "not_verified",
        "not_verified",
        "not_verified",
        "not_verified",
        "not_verified",
    ),
}


@dataclass(frozen=True)
class EvidenceAction:
    action_id: str
    title: str
    rationale: str
    evidence_node: str
    mode: str = "human_review"

    def to_dict(self):
        return {
            "action_id": self.action_id,
            "title": self.title,
            "rationale": self.rationale,
            "evidence_node": self.evidence_node,
            "mode": self.mode,
            "automatic_network_requests": 0,
            "automatically_executable": False,
        }


@dataclass(frozen=True)
class EvidencePlan:
    check_id: str
    outcome: str
    resolved_nodes: int
    total_nodes: int
    missing_evidence: tuple[str, ...]
    next_actions: tuple[EvidenceAction, ...]

    def to_dict(self):
        return {
            "schema_version": "1.0",
            "check_id": self.check_id,
            "outcome": self.outcome,
            "resolved_nodes": self.resolved_nodes,
            "total_nodes": self.total_nodes,
            "missing_evidence": list(self.missing_evidence),
            "next_actions": [
                action.to_dict()
                for action in self.next_actions
            ],
            "xss_verification": "not_verified",
            "vulnerability_confirmed": False,
            "limitations": [
                "Resolved node count is not a security score.",
                "Recommendations require authorized human review.",
                "No requests or exploit attempts are performed.",
            ],
        }


def build_evidence_plan(graph):
    """Recommend bounded next steps using verified graph states."""

    if not isinstance(graph, ProofGraph):
        raise TypeError("Expected a ProofGraph")

    if graph.check_id != "xss_passive_indicators":
        raise ValueError("Unsupported check")

    if graph.xss_verification != "not_verified":
        raise ValueError("Unsupported verification state")

    if graph.outcome not in EXPECTED_STATES:
        raise ValueError("Unsupported graph outcome")

    nodes = {
        node.node_id: node
        for node in graph.nodes
    }

    if (
        len(graph.nodes) != len(EXPECTED_NODES)
        or set(nodes) != set(EXPECTED_NODES)
    ):
        raise ValueError("Unexpected evidence graph structure")

    actual_states = tuple(
        nodes[name].state
        for name in EXPECTED_NODES
    )

    if actual_states != EXPECTED_STATES[graph.outcome]:
        raise ValueError("Inconsistent evidence states")

    resolved = sum(
        state in {"observed", "not_observed"}
        for state in actual_states
    )

    missing = tuple(
        name
        for name in EXPECTED_NODES
        if nodes[name].state == "not_verified"
    )

    if graph.outcome == "reflection_observed":
        contexts = nodes["context_classification"].contexts

        if (
            not isinstance(contexts, (tuple, list))
            or not contexts
        ):
            raise ValueError("Missing reflection contexts")

        if "script_code" in contexts:
            encoding_title = "Review JavaScript string escaping"
            encoding_reason = (
                "Reflection occurs inside a script. "
                "A marker alone cannot establish safe "
                "or unsafe JavaScript encoding."
            )
        elif "attribute" in contexts:
            encoding_title = "Review HTML attribute encoding"
            encoding_reason = (
                "Reflection occurs in an HTML attribute. "
                "Quotation and context-specific encoding "
                "require independent review."
            )
        else:
            encoding_title = "Review context-aware output encoding"
            encoding_reason = (
                "Reflection is observed, but the correct "
                "output encoding has not been verified."
            )

        actions = (
            EvidenceAction(
                "review_output_encoding",
                encoding_title,
                encoding_reason,
                "encoding_review",
            ),
            EvidenceAction(
                "review_exploitability_evidence",
                "Review whether exploitability is established",
                "Do not confirm XSS without independent, "
                "authorized evidence of exploitability.",
                "execution_verification",
            ),
        )

    elif graph.outcome == "reflection_not_observed":
        actions = (
            EvidenceAction(
                "review_test_coverage",
                "Review input and response coverage",
                "A marker was not reflected in one response. "
                "This does not establish the absence of XSS.",
                "context_classification",
            ),
        )

    else:
        actions = (
            EvidenceAction(
                "review_evidence_collection",
                "Review missing or incomplete observations",
                "Check collection completeness and "
                "candidate-selection constraints before "
                "drawing a security conclusion.",
                "input_discovery",
            ),
        )

    return EvidencePlan(
        check_id="xss_passive_indicators",
        outcome=graph.outcome,
        resolved_nodes=resolved,
        total_nodes=len(EXPECTED_NODES),
        missing_evidence=missing,
        next_actions=actions,
    )
