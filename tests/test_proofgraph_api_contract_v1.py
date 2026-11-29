import json

from security_scanner.report import _build_optional_proofgraph
from security_scanner.checks.reflection_workflow import (
    ReflectionWorkflowResult,
)


def result(state="reflected", contexts=("script_code",),
           source="get_form", status=200):
    observation = ReflectionWorkflowResult(
        state=state,
        contexts=contexts,
        candidate_source=source,
        http_status=status,
    )
    return _build_optional_proofgraph(observation)


def test_contract_version_and_identity():
    data = result()

    assert data["schema_version"] == "1.0"
    assert data["check_id"] == "xss_passive_indicators"
    assert data["report_type"] == "xss_evidence_investigation"


def test_contract_never_confirms_xss():
    data = result()

    assert data["vulnerability_confirmed"] is False
    assert data["xss_verification"] == "not_verified"
    assert data["proof_graph"]["xss_verification"] == "not_verified"


def test_graph_links_reference_existing_nodes():
    graph = result()["proof_graph"]

    ids = {node["id"] for node in graph["nodes"]}
    assert len(ids) == len(graph["nodes"])

    for link in graph["links"]:
        assert link["source"] in ids
        assert link["target"] in ids


def test_plan_matches_graph_evidence():
    data = result()
    graph = data["proof_graph"]
    plan = data["evidence_plan"]

    missing = {
        node["id"]
        for node in graph["nodes"]
        if node["state"] == "not_verified"
    }

    assert set(plan["missing_evidence"]) == missing
    assert plan["total_nodes"] == len(graph["nodes"])
    assert plan["resolved_nodes"] == (
        len(graph["nodes"]) - len(missing)
    )


def test_next_action_is_manual():
    data = result()
    action = data["next_action"]

    assert action == data["evidence_plan"]["next_actions"][0]
    assert action["mode"] == "human_review"
    assert action["automatically_executable"] is False
    assert action["automatic_network_requests"] == 0


def test_missing_candidate_source_omits_investigation():
    assert result(source=None) is None


def test_partial_response_omits_investigation():
    assert result(status=206) is None


def test_nonreflection_does_not_mean_safe():
    data = result(state="not_reflected", contexts=())

    assert data["outcome"] == "reflection_not_observed"
    assert data["vulnerability_confirmed"] is False


def test_payload_is_json_serializable_and_bounded():
    data = result()
    serialized = json.dumps(
        data,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")

    assert len(serialized) <= 8192
    assert json.loads(serialized) == data


def test_id_is_stable_but_not_scan_unique():
    assert result()["report_id"] == result()["report_id"]
