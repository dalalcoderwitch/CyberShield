import pytest

from validation.phase06.campaign import load_inputs, metrics, phase04
from security_scanner.checks.registry import CHECK_DEFINITIONS


def test_all_registered_checks_have_integrated_and_distinct_fixture_ids():
    cases = list(load_inputs())
    ids = {case["id"] for case, _, _ in cases}
    checks = {definition.check_id for definition in CHECK_DEFINITIONS}
    assert len(ids) == len(cases)
    assert len(checks) == 30
    assert {case["check"] for case, _, _ in cases if case["level"] == "L3"} == checks


@pytest.mark.parametrize("event", ["socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system"])
def test_network_and_subprocess_guard_denies_event(event):
    with pytest.raises(RuntimeError, match="denied"):
        phase04.close_network(event, ())


def test_metrics_preserve_false_decisions_abstention_and_structural_boundaries():
    def row(case_id, kind, expected, actual, status):
        return {
            "case_id": case_id, "check_id": "synthetic", "kind": kind,
            "expected": {"label": expected}, "actual": {"label": actual, "state": status},
            "unexpected_error": False,
        }

    evidence = [
        row("one", "security", "PASS", None, "inconclusive"),
        row("two", "security", None, "PASS", "completed"),
        row("three", "source_map_shape", "SHAPE_RECOGNIZED", "SHAPE_RECOGNIZED", "completed"),
    ]
    result = metrics(evidence * 3)
    assert result["cases"] == 3 and result["executions"] == 9
    assert result["matches"] == 1
    assert result["repeatability"] == 1
    assert result["decisive_coverage"] == 0
    assert result["decisive_accuracy"] is None
    assert result["per_class"]["PASS"]["fn_including_abstentions"] == 1
    assert result["decisive_despite_nondecisive_oracle"] == 1
