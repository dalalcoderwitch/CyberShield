"""Network-denied replay of authored CyberShield development controls."""

import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch

from validation.phase04 import replay as phase04
from validation.phase05 import replay as phase05

HERE = Path(__file__).resolve().parent
CATEGORIES = ("PASS", "SECURITY_MISCONFIGURATION", "VULNERABILITY")
FIXED_TIME = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)


class FixtureClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return FIXED_TIME.replace(tzinfo=None) if tz is None else FIXED_TIME.astimezone(tz)


def load_inputs():
    cases = json.loads((HERE / "cases.json").read_bytes())
    oracles = json.loads((HERE / "oracle.json").read_bytes())
    ids = {case["id"] for case in cases}
    if len(cases) != len(ids) or ids != oracles.keys():
        raise ValueError("Fixture and oracle inventories differ")
    for case in cases:
        yield case, oracles[case["id"]], HERE / "oracle.json"

    historical = json.loads((phase04.FIXTURE_DIR / "fixtures.json").read_bytes())
    history_oracle = phase04.FIXTURE_DIR / "oracle.json"
    historical_labels = json.loads(history_oracle.read_bytes())["labels"]
    for case in historical:
        if case["check"] == "header_hsts":
            continue
        expected = historical_labels[case["id"]]
        level = "L1" if case["kind"] == "source_map_shape" else "L3"
        yield ({**case, "id": "p04/" + case["id"], "adapter": "phase04", "level": level},
               {key: expected[key] for key in ("label", "state", "verification")}, history_oracle)
    for case in phase05.CASES:
        label = phase05.ORACLE[case["id"]]
        yield ({**case, "id": "p05/" + case["id"], "check": "header_hsts",
                "kind": "security", "adapter": "phase05", "level": "L3"},
               {"label": label, "state": "completed" if label else "operational_failure",
                "verification": "CONFIRMED" if label else None}, phase05.ORACLE_FILE)


def fields(row):
    return {"label": row["security_verdict"], "state": row["assessment_state"],
            "verification": row["verification_level"], "reason": row["reason_code"]}


def dns_finding(check, evidence):
    from security_scanner.checks.dns_checks import (
        DMARCCheckEvaluator, DMARCEvidence, SPFCheckEvaluator, SPFEvidence,
    )
    from security_scanner.checks.dnssec_checks import DNSSECCheckEvaluator, DNSSECEvidence
    from security_scanner.checks.registry import create_default_registry
    from security_scanner.checks.takeover_checks import TakeoverEvidence, evaluate_takeover_evidence

    if check == "subdomain_takeover_indicators":
        return evaluate_takeover_evidence(TakeoverEvidence(**evidence))
    evaluator, fixture_type = {
        "dns_spf": (SPFCheckEvaluator, SPFEvidence),
        "dns_dmarc": (DMARCCheckEvaluator, DMARCEvidence),
        "dnssec": (DNSSECCheckEvaluator, DNSSECEvidence),
    }[check]
    return evaluator(create_default_registry().get(check)).evaluate(fixture_type(**evidence))


def normalized_disclosure(raw):
    from security_scanner.checks.disclosure_evidence import (
        DisclosureEvidence, classify_error_sample, classify_server_headers,
    )
    from security_scanner.checks.passive_evidence import collect_passive_xss_sample

    values = dict(raw)
    for key in ("sensitive_results", "directory_results", "public_file_results"):
        if key in values:
            values[key] = tuple(map(tuple, values[key]))
    if "server_fields" in values:
        names, types = classify_server_headers(values.pop("server_fields"))
        values.update(server_headers_available=True, server_header_names=names, server_info_types=types)
    if "error_sample" in values:
        values["error_patterns"] = classify_error_sample(values.pop("error_sample").encode())
    if "html" in values:
        html = dict(values.pop("html"))
        values["passive_xss"] = collect_passive_xss_sample(html.pop("sample").encode(), **html)
    return DisclosureEvidence(**values)


def response_finding(check, evidence):
    from security_scanner.checks.response_runner import (
        evaluate_cache_evidence, evaluate_passive_evidence, evaluate_week3_evidence,
    )

    if check == "cache_security":
        results = evaluate_cache_evidence(evidence)
    elif check in {"xss_passive_indicators", "sqli_passive_indicators"}:
        results = evaluate_passive_evidence(evidence)
    else:
        with patch("security_scanner.checks.tls_checks.datetime", FixtureClock):
            results = evaluate_week3_evidence(evidence)
    return next(row for row in results if row.check_id == check)


def observe_report(case):
    from types import SimpleNamespace

    from requests.structures import CaseInsensitiveDict
    from urllib3._collections import HTTPHeaderDict

    from security_scanner.report import scan_target
    from security_scanner.scanner import _collect_set_cookie_observations

    evidence = case["evidence"]
    status = evidence.get("status", 200)
    error = evidence.get("transport_error")
    target_url = "https://fixture.invalid/"
    raw_headers = HTTPHeaderDict()
    for name, value in evidence.get("fields", []):
        raw_headers.add(name, value)
    response = SimpleNamespace(raw=SimpleNamespace(headers=raw_headers))
    headers = CaseInsensitiveDict(raw_headers)
    if "Set-Cookie" in headers:
        del headers["Set-Cookie"]

    def collect(_target, **captures):
        available, cookies = _collect_set_cookie_observations(response)
        captures["cookie_evidence_capture"].update(available=available, observations=cookies)
        captures["access_evidence_capture"].update(
            available=True, location_values=tuple(raw_headers.getlist("Location")),
        )
        captures["tls_metadata"].update(evidence.get("tls_metadata", {}))
        if "supplemental" in evidence:
            captures["validated_target_capture"].update(
                target=(None, "fixture.invalid"), takeover_hostname="fixture.invalid",
            )
        return (None if error else status), ({} if error else headers), error

    with ExitStack() as stack:
        stack.enter_context(patch("security_scanner.report._safe_get_response", side_effect=collect))
        stack.enter_context(patch("security_scanner.checks.tls_checks.datetime", FixtureClock))
        pending_queries = (
            install_report_doubles(stack, evidence["supplemental"])
            if "supplemental" in evidence else set()
        )
        report = scan_target(target_url, include_assessment_v1=True, include_expanded_checks=True, authorization_confirmed=True)
    if pending_queries:
        raise AssertionError(f"Fixture DNS answers were not consumed: {sorted(pending_queries)}")
    report = json.loads(json.dumps(report))
    finding = next(row for row in report["findings"] if row["check_id"] == case["check"])
    assessment = report["assessment_v1"]
    selected = next(row for row in assessment["results"] if row["check_id"] == case["check"])
    if len(assessment["results"]) != 30 or sum(assessment["summary"]["assessment_states"].values()) != 30:
        raise AssertionError("Invalid integrated assessment inventory or arithmetic")
    return {**fields(selected), "legacy": finding["status"]}


def install_report_doubles(stack, fixture):
    """Provide recorded collector returns before any supplemental work can run."""
    import dns.exception
    import dns.flags
    import dns.message
    import dns.name
    import dns.rcode
    import dns.resolver
    import dns.rrset
    from types import SimpleNamespace

    def redirect_probe(_target, *, deadline, capture):
        capture.update(fixture.get("http_probe", {}))
        return capture.get("error")

    def redirect_answers(_destination, *, deadline, capture=None):
        answers = fixture.get("redirect_dns", {})
        if capture is not None:
            capture.update(answers)
        return answers.get("addresses")

    def cors_probe(_target, *, deadline, capture):
        capture.update(fixture.get("cors", {}))
        return capture.get("error")

    resolver_fixture = fixture.get("dns_answers", {})
    pending_queries = set(resolver_fixture)

    class FixtureResolver:
        def use_edns(self, *args, **kwargs):
            pass

        def resolve(self, name, kind, **kwargs):
            key = f"{name}/{kind}"
            entry = resolver_fixture.get(key)
            if entry is None:
                raise dns.resolver.NoAnswer()
            pending_queries.discard(key)
            if entry.get("failure") in {"servfail", "timeout"}:
                raise {
                    "servfail": dns.resolver.NoNameservers,
                    "timeout": dns.exception.Timeout,
                }[entry["failure"]]()
            response = dns.message.make_response(dns.message.make_query(name, kind))
            if entry.get("ad"):
                response.flags |= dns.flags.AD
            looked_up = dns.name.from_text(name)
            for owner, record_type, *rdata in entry.get("rrsets", []):
                response.answer.append(dns.rrset.from_text(owner, 60, "IN", record_type, *rdata))
            if entry.get("failure") == "nxdomain":
                response.set_rcode(dns.rcode.NXDOMAIN)
                raise dns.resolver.NXDOMAIN(qnames=[looked_up], responses={looked_up: response})
            selected = next((rrset for rrset in response.answer
                             if rrset.name == looked_up and rrset.rdtype == dns.rdatatype.from_text(kind)), None)
            return SimpleNamespace(rrset=selected, response=response)

    stack.enter_context(patch("dns.resolver.Resolver", return_value=FixtureResolver()))
    stack.enter_context(patch("security_scanner.report._safe_http_redirect_probe", side_effect=redirect_probe))
    stack.enter_context(patch("security_scanner.report._resolve_redirect_location_addresses",
                              side_effect=redirect_answers))
    stack.enter_context(patch("security_scanner.report._safe_cors_preflight", side_effect=cors_probe))
    stack.enter_context(patch("security_scanner.report._collect_disclosure_evidence",
                              return_value=normalized_disclosure(fixture.get("disclosure", {}))))
    return pending_queries


def observe(case):
    from security_scanner.assessment import build_assessment
    from security_scanner.checks.evidence import EvidenceCollection

    check = case["check"]
    adapter = case["adapter"]
    if adapter == "phase04":
        return phase04.run_case(case)
    if adapter == "phase05":
        return fields(phase05.observe(case)["assessment"])
    if adapter == "report":
        return observe_report(case)
    inputs = dict(case["evidence"])
    context = case.get("assessment", {})
    if adapter == "dns":
        finding = dns_finding(check, inputs)
        settings = {"http_status": None, "headers": {}}
    elif adapter == "response":
        headers = inputs.pop("headers", {})
        disclosure = normalized_disclosure(inputs.pop("disclosure")) if "disclosure" in inputs else None
        evidence = EvidenceCollection(_headers=headers, disclosure_evidence=disclosure, **inputs)
        finding = response_finding(check, evidence)
        settings = {
            "headers": {name: ", ".join(evidence.values_for_header(name)) for name in headers},
            "http_status": evidence.http_status,
            "verified_tls_observation": evidence.tls_verified is True,
            "probe_error": evidence.http_probe_error,
            "redirect_status": evidence.http_probe_status,
            "redirect_location_present": bool(evidence.http_probe_location),
            "cors_error": evidence.cors_probe_error,
            "public_file_results": disclosure.public_file_results if disclosure else (),
        }
    else:
        raise ValueError(f"Unknown fixture adapter {adapter}")
    report = build_assessment([finding.to_dict()], **(settings | context))
    report = json.loads(json.dumps(report))
    actual = next(row for row in report["results"] if row["check_id"] == check)
    if sum(report["summary"]["assessment_states"].values()) != len(report["results"]):
        raise AssertionError("Invalid assessment state arithmetic")
    if sum(report["summary"]["security_verdicts"].values()) != int(actual["security_verdict"] is not None):
        raise AssertionError("Invalid assessment verdict arithmetic")
    return {**fields(actual), "legacy": finding.status}


def ratio(a, b):
    return a / b if b else None


def metrics(records):
    cases = defaultdict(list)
    for row in records:
        cases[row["case_id"]].append(row)
    counts = Counter()
    matrix = {name: Counter() for name in CATEGORIES}
    for group in cases.values():
        first = group[0]
        actual = first["actual"]
        stable = all(row["actual"] == actual for row in group)
        expected = first["expected"]
        counts["cases"] += 1
        counts["stable"] += stable
        counts["matches"] += stable and all(actual.get(key) == value for key, value in expected.items())
        counts["unexpected_execution_failure"] += any(row.get("unexpected_error") for row in group)
        counts["operational_observations"] += stable and actual.get("state") == "operational_failure"
        counts["simulated_operational_agreements"] += (
            stable and expected.get("state") == actual.get("state") == "operational_failure"
        )
        counts["inconclusive_observations"] += stable and actual.get("state") == "inconclusive"
        counts["decisive_despite_nondecisive_oracle"] += (
            first["kind"] == "security" and stable and expected["label"] not in CATEGORIES
            and actual.get("label") in CATEGORIES
        )
        if first["kind"] == "security" and expected["label"] in CATEGORIES:
            category = actual.get("label") if stable else None
            matrix[expected["label"]][category or (actual.get("state") if stable else "unstable")] += 1
    decisive = sum(row[name] for row in matrix.values() for name in CATEGORIES)
    decisive_oracle = sum(sum(row.values()) for row in matrix.values())
    correct = sum(matrix[name][name] for name in CATEGORIES)
    per_class = {}
    for name in CATEGORIES:
        tp = matrix[name][name]
        fp = sum(matrix[other][name] for other in CATEGORIES if other != name)
        fn = sum(matrix[name].values()) - tp
        per_class[name] = {"fp": fp, "fn_including_abstentions": fn, "precision": ratio(tp, tp + fp),
                           "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn)}
    return {**{key: counts[key] for key in ("cases", "stable", "matches", "unexpected_execution_failure",
                                            "operational_observations", "simulated_operational_agreements",
                                            "inconclusive_observations", "decisive_despite_nondecisive_oracle")},
            "executions": len(records), "mismatches": counts["cases"] - counts["matches"],
            "check_ids": sorted({row["check_id"] for row in records}),
            "decisive_cases_with_decisive_oracle": decisive, "decisive_oracle_cases": decisive_oracle,
            "decisive_accuracy": ratio(correct, decisive), "decisive_coverage": ratio(decisive, decisive_oracle),
            "operational_rate": ratio(counts["operational_observations"], len(cases)),
            "inconclusive_rate": ratio(counts["inconclusive_observations"], len(cases)),
            "repeatability": ratio(counts["stable"], len(cases)),
            "confusion_matrix": {name: dict(row) for name, row in matrix.items()}, "per_class": per_class}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", required=True, type=Path)
    parser.add_argument("--pin-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(phase04.ROOT):
        parser.error("Use an external output directory")
    pin = phase04.require_identity(args.pin, args.pin_sha256)
    sys.addaudithook(phase04.close_network)
    from security_scanner.checks.registry import CHECK_DEFINITIONS

    cases = list(load_inputs())
    checks = {item.check_id for item in CHECK_DEFINITIONS}
    if len(checks) != 30 or checks != {case["check"] for case, _, _ in cases}:
        raise ValueError("Inventory differs from the 30-check registry")
    if len({case["id"] for case, _, _ in cases}) != len(cases):
        raise ValueError("Duplicate case ID")

    args.output.mkdir()
    encode = phase04.json_bytes
    sha = phase04.digest
    inputs = {
        "campaign.py": sha(Path(__file__).read_bytes()),
        "cases.json": sha((HERE / "cases.json").read_bytes()),
        "oracle.json": sha((HERE / "oracle.json").read_bytes()),
    }
    records = []
    with (args.output / "records.jsonl").open("xb") as stream:
        for round_number in range(1, 4):
            for case, expected, oracle_file in cases:
                started = time.perf_counter()
                timestamp = datetime.now(timezone.utc).isoformat()
                try:
                    actual = observe(case)
                    error = False
                except Exception as exc:
                    actual = {"label": None, "state": "harness_error", "verification": None,
                              "error": f"{type(exc).__name__}: {exc}"}
                    error = True
                record = {
                    "case_id": case["id"], "check_id": case["check"], "level": case["level"],
                    "kind": case["kind"], "round": round_number,
                    "time_utc": timestamp, "duration_seconds": time.perf_counter() - started,
                    "source_pin_sha256": args.pin_sha256, "harness_sha256": inputs["campaign.py"],
                    "fixture_sha256": sha(encode(case)), "oracle_sha256": sha(oracle_file.read_bytes()),
                    "raw_evidence": case, "expected": expected, "actual": actual, "unexpected_error": error,
                }
                record["record_sha256"] = sha(encode(record))
                stream.write(json.dumps(record, sort_keys=True).encode() + b"\n")
                stream.flush()
                records.append(record)
    overview = {
        "by_level": {level: metrics([r for r in records if r["level"] == level])
                     for level in sorted({r["level"] for r in records})},
        "by_check": {check: metrics([r for r in records if r["check_id"] == check])
                     for check in sorted(checks)},
    }
    (args.output / "metrics.json").write_bytes(encode(overview))
    (args.output / "identity.json").write_bytes(encode(pin))
    (args.output / "campaign-inputs.json").write_bytes(encode(inputs))
    manifest = {file.name: sha(file.read_bytes()) for file in sorted(args.output.iterdir())}
    (args.output / "sha256-manifest.json").write_bytes(encode(manifest))
    print({level: {key: value[key] for key in ("cases", "executions", "mismatches", "unexpected_execution_failure")}
           for level, value in overview["by_level"].items()})


if __name__ == "__main__":
    main()
