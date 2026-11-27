"""ProofGraph v1: deterministic, explainable security evidence.

Consumes sanitized reflection observations only.
Does not send requests, execute scripts, or retain raw payloads.
"""

from dataclasses import dataclass


_ALLOWED_CONTEXTS = frozenset({
    "html_text",
    "attribute",
    "script_code",
    "script_data",
    "style_text",
    "comment",
})

_ALLOWED_SOURCES = frozenset({
    "get_form",
    "link",
    "url",
    "current_url",
})


@dataclass(frozen=True)
class ProofNode:
    node_id: str
    label: str
    state: str
    explanation: str
    contexts: tuple[str, ...] = ()

    def to_dict(self):
        return {
            "id": self.node_id,
            "label": self.label,
            "state": self.state,
            "explanation": self.explanation,
            "contexts": list(self.contexts),
        }


@dataclass(frozen=True)
class ProofLink:
    source: str
    target: str
    relationship: str

    def to_dict(self):
        return {
            "source": self.source,
            "target": self.target,
            "relationship": self.relationship,
        }


@dataclass(frozen=True)
class ProofGraph:
    check_id: str
    outcome: str
    xss_verification: str
    nodes: tuple[ProofNode, ...]
    links: tuple[ProofLink, ...]

    def __post_init__(self):
        ids = [node.node_id for node in self.nodes]

        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate proof node")

        for link in self.links:
            if link.source not in ids or link.target not in ids:
                raise ValueError("Invalid proof link")

    def to_dict(self):
        return {
            "schema_version": "1.0",
            "check_id": self.check_id,
            "outcome": self.outcome,
            "xss_verification": self.xss_verification,
            "nodes": [
                node.to_dict() for node in self.nodes
            ],
            "links": [
                link.to_dict() for link in self.links
            ],
            "limitations": [
                "Reflection is not proof of XSS.",
                "Output encoding was not verified by this graph.",
                "JavaScript execution was not tested.",
                "No raw marker, payload, or response body is retained.",
            ],
        }


def build_reflection_proofgraph(observation):
    """Build a bounded XSS evidence graph from a workflow result.

    Unknown, inconsistent, or malformed observations fail closed.
    """

    state = getattr(observation, "state", None)
    status = getattr(observation, "http_status", None)
    source = getattr(observation, "candidate_source", None)
    contexts = getattr(observation, "contexts", ())

    valid_status = type(status) is int and status == 200
    valid_source = (
        isinstance(source, str)
        and source in _ALLOWED_SOURCES
    )

    valid_contexts = (
        isinstance(contexts, (tuple, list))
        and len(contexts) <= len(_ALLOWED_CONTEXTS)
        and all(
            isinstance(item, str)
            and item in _ALLOWED_CONTEXTS
            for item in contexts
        )
    )

    safe_contexts = (
        tuple(dict.fromkeys(contexts))
        if valid_contexts
        else ()
    )

    reflected = (
        valid_status
        and valid_source
        and state == "reflected"
        and valid_contexts
        and bool(safe_contexts)
    )

    not_reflected = (
        valid_status
        and valid_source
        and state == "not_reflected"
        and valid_contexts
        and not safe_contexts
    )

    candidate_observed = reflected or not_reflected

    if reflected:
        outcome = "reflection_observed"
        reflection_state = "observed"
        reflection_explanation = (
            "A harmless unique marker was observed "
            "in the analyzed HTTP response."
        )
    elif not_reflected:
        outcome = "reflection_not_observed"
        reflection_state = "not_observed"
        reflection_explanation = (
            "The marker was not observed in this "
            "specific completed probe response."
        )
    else:
        outcome = "insufficient_evidence"
        reflection_state = "not_verified"
        reflection_explanation = (
            "No consistent, complete reflection "
            "observation is available."
        )

    nodes = (
        ProofNode(
            node_id="input_discovery",
            label="Input discovery",
            state=(
                "observed"
                if candidate_observed
                else "not_verified"
            ),
            explanation=(
                "A permitted GET candidate was selected."
                if candidate_observed
                else "Input candidate selection was not verified."
            ),
        ),
        ProofNode(
            node_id="reflection_probe",
            label="Reflection probe",
            state=reflection_state,
            explanation=reflection_explanation,
        ),
        ProofNode(
            node_id="context_classification",
            label="Reflection context",
            state=(
                "observed" if reflected else "not_verified"
            ),
            explanation=(
                "The reflected marker context was classified."
                if reflected
                else "No verified reflection context is available."
            ),
            contexts=safe_contexts if reflected else (),
        ),
        ProofNode(
            node_id="encoding_review",
            label="Output encoding",
            state="not_verified",
            explanation=(
                "Context-appropriate output encoding "
                "was not established by this observation."
            ),
        ),
        ProofNode(
            node_id="execution_verification",
            label="XSS exploitability",
            state="not_verified",
            explanation=(
                "Script execution and XSS exploitability "
                "were not established."
            ),
        ),
    )

    links = (
        ProofLink(
            "input_discovery",
            "reflection_probe",
            "precedes",
        ),
        ProofLink(
            "reflection_probe",
            "context_classification",
            "provides_context",
        ),
        ProofLink(
            "context_classification",
            "encoding_review",
            "requires_review",
        ),
        ProofLink(
            "encoding_review",
            "execution_verification",
            "insufficient_for_confirmation",
        ),
    )

    return ProofGraph(
        check_id="xss_passive_indicators",
        outcome=outcome,
        xss_verification="not_verified",
        nodes=nodes,
        links=links,
    )
