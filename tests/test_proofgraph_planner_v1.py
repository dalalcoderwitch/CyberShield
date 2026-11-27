import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from security_scanner.checks.proofgraph import (
    build_reflection_proofgraph,
)
from security_scanner.checks.proofgraph_planner import (
    build_evidence_plan,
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


def plan_for(**kwargs):
    graph = build_reflection_proofgraph(
        observation(**kwargs)
    )
    return build_evidence_plan(graph)


def test_script_reflection_prioritizes_js_encoding():
    plan = plan_for()

    assert plan.next_actions[0].action_id == (
        "review_output_encoding"
    )
    assert "JavaScript" in plan.next_actions[0].title


def test_attribute_reflection_prioritizes_attribute_encoding():
    plan = plan_for(contexts=("attribute",))

    assert "attribute" in plan.next_actions[0].title


def test_html_reflection_uses_general_encoding_review():
    plan = plan_for(contexts=("html_text",))

    assert plan.next_actions[0].action_id == (
        "review_output_encoding"
    )
    assert "context-aware" in plan.next_actions[0].title


def test_observed_reflection_has_three_resolved_nodes():
    plan = plan_for()

    assert plan.resolved_nodes == 3
    assert plan.total_nodes == 5
    assert plan.missing_evidence == (
        "encoding_review",
        "execution_verification",
    )


def test_missing_exploitability_is_never_confirmed():
    data = plan_for().to_dict()

    assert data["xss_verification"] == "not_verified"
    assert data["vulnerability_confirmed"] is False


def test_nonreflection_does_not_mean_safe():
    plan = plan_for(
        state="not_reflected",
        contexts=(),
    )

    assert plan.outcome == "reflection_not_observed"
    assert plan.resolved_nodes == 2
    assert plan.next_actions[0].action_id == (
        "review_test_coverage"
    )


def test_inconclusive_result_requests_evidence_review():
    plan = build_evidence_plan(
        build_reflection_proofgraph(None)
    )

    assert plan.resolved_nodes == 0
    assert plan.next_actions[0].action_id == (
        "review_evidence_collection"
    )


def test_all_actions_are_offline_human_reviews():
    cases = (
        plan_for(),
        plan_for(
            state="not_reflected",
            contexts=(),
        ),
        build_evidence_plan(
            build_reflection_proofgraph(None)
        ),
    )

    for plan in cases:
        for action in plan.to_dict()["next_actions"]:
            assert action["automatic_network_requests"] == 0
            assert action["automatically_executable"] is False
            assert action["mode"] == "human_review"


def test_raw_observation_data_never_leaks():
    item = observation()
    item.marker = "SECRET_MARKER_VALUE"
    item.response_body = "PRIVATE_HTTP_RESPONSE"

    plan = build_evidence_plan(
        build_reflection_proofgraph(item)
    )
    output = json.dumps(plan.to_dict())

    assert "SECRET_MARKER_VALUE" not in output
    assert "PRIVATE_HTTP_RESPONSE" not in output


def test_plan_is_deterministic_and_bounded():
    first = plan_for().to_dict()
    second = plan_for().to_dict()

    assert first == second
    assert len(json.dumps(first)) < 4096
    assert len(first["next_actions"]) <= 2


def test_inconsistent_graph_is_rejected():
    graph = build_reflection_proofgraph(
        observation()
    )
    invalid = replace(
        graph,
        outcome="reflection_not_observed",
    )

    with pytest.raises(ValueError):
        build_evidence_plan(invalid)


def test_untrusted_type_is_rejected():
    with pytest.raises(TypeError):
        build_evidence_plan({"outcome": "reflection_observed"})
