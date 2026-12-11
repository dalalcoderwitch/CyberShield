"""Scanner-level ProofGraph integration tests.

Real report assembly and GET candidate discovery.
HTTP and active probe execution are mocked.
No live network calls are permitted.
"""

from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from security_scanner import report as report_module
from security_scanner.checks import reflection_workflow
from security_scanner.checks.result import CheckResult
from security_scanner.checks.disclosure_evidence import (
    DisclosureEvidence,
)


TARGET = "https://ginandjuice.shop/catalog"

HTML = (
    b'<form method="GET" action="/catalog">'
    b'<input name="searchTerm" type="text"></form>'
)
HTML += b" " * (16840 - len(HTML))


def make_result(check_id):
    return CheckResult(
        check_id=check_id,
        title=check_id,
        status="not_verified",
        severity="info",
        confidence="low",
        evidence="Synthetic test evidence.",
        explanation="No vulnerability established.",
        recommendation="Review evidence.",
        limitations=("Mocked integration test.",),
    )


@pytest.fixture
def isolated_scanner(monkeypatch):
    http_calls = []
    validated = (
        urlsplit(TARGET),
        "ginandjuice.shop",
        ["93.184.216.34"],
    )

    def fake_get(url, **kwargs):
        http_calls.append(url)

        destination = kwargs.get("validated_target_capture")
        if destination is not None:
            destination["target"] = validated

        disclosure = kwargs.get("disclosure_evidence_capture")
        if disclosure is not None:
            disclosure.update(
                sample=HTML,
                sample_complete=True,
                media_type="text/html",
            )

        return 200, {}, None

    monkeypatch.setattr(
        report_module, "_safe_get_response", fake_get
    )
    monkeypatch.setattr(
        report_module, "_safe_cors_preflight",
        lambda *a, **k: None,
    )
    monkeypatch.setattr(
        report_module, "_safe_http_redirect_probe",
        lambda *a, **k: "connection",
    )
    monkeypatch.setattr(
        report_module, "_collect_disclosure_evidence",
        lambda *a, **k: DisclosureEvidence(),
    )
    monkeypatch.setattr(
        report_module, "evaluate_shared_week3_checks",
        lambda *a, **k: (),
    )
    monkeypatch.setattr(
        report_module, "evaluate_cache_evidence",
        lambda *a, **k: (),
    )
    monkeypatch.setattr(
        report_module, "evaluate_passive_evidence",
        lambda *a, **k: (
            make_result("xss_passive_indicators"),
            make_result("sqli_passive_indicators"),
        ),
    )

    for function, check_id in (
        ("evaluate_spf_domain", "dns_spf"),
        ("evaluate_dmarc_domain", "dns_dmarc"),
        ("evaluate_dnssec_domain", "dnssec"),
        (
            "evaluate_takeover_domain",
            "subdomain_takeover_indicators",
        ),
    ):
        monkeypatch.setattr(
            report_module,
            function,
            lambda *a, _id=check_id, **k: make_result(_id),
        )

    monkeypatch.setattr(
        report_module,
        "safe_correlate_findings",
        lambda *a, **k: (),
    )

    return http_calls


def active_scan():
    return report_module.scan_target(
        TARGET,
        include_expanded_checks=True,
        include_active_reflection=True,
        authorization_confirmed=True,
    )


def test_default_scan_does_not_start_active_probe(
    monkeypatch, isolated_scanner
):
    def forbidden_probe(*args, **kwargs):
        pytest.fail("Default scan started an active probe")

    monkeypatch.setattr(
        reflection_workflow,
        "run_reflection_probe",
        forbidden_probe,
    )

    data = report_module.scan_target(
        TARGET,
        include_expanded_checks=True, authorization_confirmed=True,
    )

    assert data["status"] == "completed"
    assert "proofgraph_investigation" not in data
    assert len(isolated_scanner) == 1


def test_real_discovery_produces_optional_proofgraph(
    monkeypatch, isolated_scanner
):
    probe_calls = []

    def fake_probe(template, **kwargs):
        probe_calls.append((template, kwargs))

        assert kwargs["authorization_confirmed"] is True
        assert callable(kwargs["sender"])
        assert template.startswith(
            "https://ginandjuice.shop/catalog?"
        )
        assert "searchTerm=" in template

        return SimpleNamespace(
            state="reflected",
            contexts=("script_code",),
            http_status=200,
        )

    monkeypatch.setattr(
        reflection_workflow,
        "run_reflection_probe",
        fake_probe,
    )

    baseline = report_module.scan_target(
        TARGET,
        include_expanded_checks=True, authorization_confirmed=True,
    )
    active = active_scan()

    assert len(probe_calls) == 1
    assert len(isolated_scanner) == 2

    assert active["summary"]["total"] == baseline["summary"]["total"]
    assert [
        f["check_id"] for f in active["findings"]
    ] == [
        f["check_id"] for f in baseline["findings"]
    ]

    investigation = active["proofgraph_investigation"]

    assert investigation["outcome"] == "reflection_observed"
    assert investigation["vulnerability_confirmed"] is False
    assert investigation["xss_verification"] == "not_verified"
    assert len(investigation["proof_graph"]["nodes"]) == 5
    assert investigation["evidence_plan"]["resolved_nodes"] == 3


def test_nonreflection_does_not_mean_no_xss(
    monkeypatch, isolated_scanner
):
    monkeypatch.setattr(
        reflection_workflow,
        "run_reflection_probe",
        lambda *a, **k: SimpleNamespace(
            state="not_reflected",
            contexts=(),
            http_status=200,
        ),
    )

    data = active_scan()
    investigation = data["proofgraph_investigation"]

    assert investigation["outcome"] == "reflection_not_observed"
    assert investigation["xss_verification"] == "not_verified"
    assert investigation["vulnerability_confirmed"] is False


def test_failed_optional_probe_does_not_abort_report(
    monkeypatch, isolated_scanner
):
    def broken_probe(*args, **kwargs):
        raise RuntimeError("Synthetic probe failure")

    monkeypatch.setattr(
        reflection_workflow,
        "run_reflection_probe",
        broken_probe,
    )

    data = active_scan()

    assert data["status"] == "completed"
    assert "proofgraph_investigation" not in data
    assert len(isolated_scanner) == 1


def test_missing_candidate_does_not_create_graph(
    monkeypatch, isolated_scanner
):
    monkeypatch.setattr(
        reflection_workflow,
        "discover_reflection_candidates",
        lambda *a, **k: (),
    )

    def forbidden_probe(*args, **kwargs):
        pytest.fail("Probe ran without an input candidate")

    monkeypatch.setattr(
        reflection_workflow,
        "run_reflection_probe",
        forbidden_probe,
    )

    data = active_scan()

    assert data["status"] == "completed"
    assert "proofgraph_investigation" not in data
    assert len(isolated_scanner) == 1
