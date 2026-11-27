"""Offline ProofGraph investigation report.

Combines sanitized evidence and its gap plan into a small,
deterministic JSON-ready artifact. No networking or raw data.
"""

from dataclasses import dataclass
from hashlib import sha256
import json

from .proofgraph import ProofGraph, build_reflection_proofgraph
from .proofgraph_planner import EvidencePlan, build_evidence_plan


_SUMMARIES = {
    "reflection_observed": (
        "Harmless input reflection observed. "
        "XSS exploitability is not verified."
    ),
    "reflection_not_observed": (
        "Marker reflection was not observed in this response. "
        "This does not establish absence of XSS."
    ),
    "insufficient_evidence": (
        "Insufficient evidence to assess reflection. "
        "No security conclusion is established."
    ),
}


@dataclass(frozen=True)
class InvestigationReport:
    graph: ProofGraph
    plan: EvidencePlan

    def __post_init__(self):
        if not isinstance(self.graph, ProofGraph):
            raise TypeError("Invalid proof graph")

        if not isinstance(self.plan, EvidencePlan):
            raise TypeError("Invalid evidence plan")

        if self.graph.check_id != self.plan.check_id:
            raise ValueError("Check identity mismatch")

        if self.graph.outcome != self.plan.outcome:
            raise ValueError("Evidence outcome mismatch")

        if self.graph.outcome not in _SUMMARIES:
            raise ValueError("Unsupported evidence outcome")

        # Rebuild the deterministic plan to reject inconsistent
        # or manually altered recommendations.
        expected = build_evidence_plan(self.graph)

        if self.plan != expected:
            raise ValueError("Inconsistent evidence plan")

    def to_dict(self):
        content = {
            "schema_version": "1.0",
            "report_type": "xss_evidence_investigation",
            "check_id": self.graph.check_id,
            "outcome": self.graph.outcome,
            "summary": _SUMMARIES[self.graph.outcome],
            "xss_verification": "not_verified",
            "vulnerability_confirmed": False,
            "proof_graph": self.graph.to_dict(),
            "evidence_plan": self.plan.to_dict(),
            "next_action": (
                self.plan.next_actions[0].to_dict()
                if self.plan.next_actions
                else None
            ),
            "limitations": [
                "This is an evidence report, not proof of exploitation.",
                "The evidence count is not a security score.",
                "The report builder makes no network requests.",
                "The content ID is not an authenticated signature.",
            ],
        }

        canonical = json.dumps(
            content,
            sort_keys=True,
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("ascii")

        content["report_id"] = (
            "PG-" + sha256(canonical).hexdigest()[:20]
        )

        return content


def build_investigation_report(observation):
    """Create one safely bounded investigation from a sanitized result."""

    graph = build_reflection_proofgraph(observation)
    plan = build_evidence_plan(graph)
    report = InvestigationReport(graph=graph, plan=plan)

    serialized = json.dumps(
        report.to_dict(),
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")

    if len(serialized) > 8192:
        raise ValueError("Investigation report exceeds size limit")

    return report
