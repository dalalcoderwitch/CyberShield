"""Replay HSTS response-boundary controls against a pinned candidate."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch

from requests.structures import CaseInsensitiveDict
from urllib3._collections import HTTPHeaderDict

from validation.phase04.replay import close_network, digest, json_bytes, require_identity, summarize

HERE = Path(__file__).resolve().parent
CASES = json.loads((HERE / "hsts_cases.json").read_bytes())
ORACLE_FILE = HERE / "hsts_oracle.json"
ORACLE = json.loads(ORACLE_FILE.read_bytes())


def observe(case):
    from security_scanner.report import scan_target

    headers = HTTPHeaderDict()
    for field in case["fields"]:
        headers.add("Strict-Transport-Security", field)
    error = case.get("transport_error")
    response = (None if error else 200, CaseInsensitiveDict(headers), error)
    with patch("security_scanner.report._safe_get_response", return_value=response):
        legacy = scan_target("https://fixture.invalid/")
        report = scan_target("https://fixture.invalid/", include_assessment_v1=True)
    report = json.loads(json.dumps(report))
    legacy_row = next(row for row in legacy["findings"] if row["check_id"] == "header_hsts")
    assessed_row = next(
        row for row in report["assessment_v1"]["results"] if row["check_id"] == "header_hsts"
    )
    opt_in_row = next(row for row in report["findings"] if row["check_id"] == "header_hsts")
    if opt_in_row != legacy_row or report["summary"] != legacy["summary"]:
        raise AssertionError("Assessment opt-in changed the legacy report")
    return {"legacy": legacy_row["status"], "assessment": assessed_row}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", required=True, type=Path)
    parser.add_argument("--pin-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    pin = require_identity(args.pin, args.pin_sha256)
    if HERE.parents[1] in args.output.resolve().parents:
        parser.error("Use an external run directory")
    ids = {case["id"] for case in CASES}
    if len(ids) != len(CASES) or ids != ORACLE.keys():
        raise ValueError("Fixture and oracle IDs differ")
    oracle_sha256 = digest(ORACLE_FILE.read_bytes())
    harness_sha256 = digest(Path(__file__).read_bytes())
    sys.addaudithook(close_network)
    args.output.mkdir()
    labels = {
        case_id: {"check": "header_hsts", "kind": "security", "label": verdict,
                  "state": "completed" if verdict else "operational_failure",
                  "verification": "CONFIRMED" if verdict else None}
        for case_id, verdict in ORACLE.items()
    }
    records = []
    with (args.output / "records.jsonl").open("xb") as stream:
        for round_number in range(1, 4):
            for case in CASES:
                timestamp = datetime.now(timezone.utc).isoformat()
                started = time.perf_counter()
                observed = observe(case)
                assessment = observed["assessment"]
                record = {
                    "case_id": case["id"], "check_id": "header_hsts", "round": round_number,
                    "time_utc": timestamp, "duration_seconds": time.perf_counter() - started,
                    "source_pin_sha256": args.pin_sha256, "harness_sha256": harness_sha256,
                    "fixture_sha256": digest(json_bytes(case)), "oracle_sha256": oracle_sha256,
                    "raw_evidence": case, "expected": labels[case["id"]], "observed": observed,
                    "actual": {"label": assessment["security_verdict"], "state": assessment["assessment_state"],
                               "verification": assessment["verification_level"]},
                }
                record["record_sha256"] = digest(json_bytes(record))
                stream.write(json.dumps(record, sort_keys=True).encode() + b"\n")
                stream.flush()
                records.append(record)
    metrics = summarize(records, labels)
    (args.output / "metrics.json").write_bytes(json_bytes(metrics))
    (args.output / "identity.json").write_bytes(json_bytes(pin))
    artifacts = {file.name: digest(file.read_bytes()) for file in sorted(args.output.iterdir())}
    (args.output / "sha256-manifest.json").write_bytes(json_bytes(artifacts))
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
