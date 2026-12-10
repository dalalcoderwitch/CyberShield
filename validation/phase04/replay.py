"""Versioned, network-denied replay of synthetic scanner evidence."""

import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from http.client import parse_headers
import io
import json
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = Path(__file__).resolve().parent
VERSION = "phase04-replay-v1"


def digest(data):
    return sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def identity():
    cmd = ["git", "-c", f"safe.directory={ROOT}", "-C", str(ROOT)]
    head = subprocess.check_output(cmd + ["rev-parse", "HEAD"]).decode().strip()
    listed = subprocess.check_output(cmd + ["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
    paths = sorted({path.decode() for path in listed.split(b"\0") if path})
    hashes = {}
    for path in paths:
        file = ROOT / path
        if file.is_symlink() or not file.is_file():
            raise ValueError(f"Unverifiable candidate file: {path}")
        hashes[path] = digest(file.read_bytes())
    return {"base_commit": head, "harness": VERSION, "files": hashes}


def require_identity(pin_file, expected_digest):
    raw = pin_file.read_bytes()
    if digest(raw) != expected_digest:
        raise ValueError("Identity pin digest mismatch")
    pin = json.loads(raw)
    if pin != identity():
        raise ValueError("Pinned candidate, harness or fixture bytes changed")
    return pin


def close_network(event, _args):
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system", "os.exec", "os.spawn"}:
        raise RuntimeError(f"Qualification replay denied {event}")


def run_case(case):
    if case["kind"] == "source_map_shape":
        from security_scanner.checks.disclosure_evidence import is_source_map_json

        return {
            "label": "SHAPE_RECOGNIZED" if is_source_map_json(case["body"].encode()) else "SHAPE_REJECTED",
            "state": "completed", "verification": None,
        }

    from security_scanner.report import scan_target

    headers = dict(parse_headers(io.BytesIO(case["headers"].encode() + b"\r\n")).items())
    response = (case["status"], headers, case.get("transport_error"))
    with patch("security_scanner.report._safe_get_response", return_value=response):
        report = scan_target("https://fixture.invalid/", include_assessment_v1=True)
    assessment = report["assessment_v1"]
    row = next(item for item in assessment["results"] if item["check_id"] == case["check"])
    summary = assessment["summary"]
    if sum(summary["assessment_states"].values()) != len(assessment["results"]):
        raise AssertionError("Inconsistent assessment state arithmetic")
    if summary["security_verdicts"] != {
        verdict: sum(item["security_verdict"] == verdict for item in assessment["results"])
        for verdict in summary["security_verdicts"]
    }:
        raise AssertionError("Inconsistent verdict arithmetic")
    return {
        "label": row["security_verdict"], "state": row["assessment_state"],
        "verification": row["verification_level"], "reason": row["reason_code"],
    }


def summarize(records, labels):
    by_case = {}
    for record in records:
        by_case.setdefault(record["case_id"], []).append(record["actual"])
    stable = {
        case: actuals[0] if all(item == actuals[0] for item in actuals) else None
        for case, actuals in by_case.items()
    }
    security_labels = ("PASS", "SECURITY_MISCONFIGURATION", "VULNERABILITY")
    rows = {verdict: Counter() for verdict in security_labels}
    per_check = {}
    for case, actual in stable.items():
        expected = labels[case]
        check = expected["check"]
        check_counts = per_check.setdefault(check, Counter())
        check_counts["unique_cases"] += 1
        check_counts["stable"] += actual is not None
        check_counts["matches"] += actual is not None and (
            actual["label"], actual["state"], actual["verification"]
        ) == (expected["label"], expected["state"], expected["verification"])
        if expected["kind"] != "security" or expected["label"] not in rows:
            continue
        category = actual["label"] if actual and actual["label"] in rows else None
        rows[expected["label"]][category or (actual["state"] if actual else "unstable")] += 1

    def ratio(a, b):
        return a / b if b else None

    metrics = {}
    for label in security_labels:
        tp = rows[label][label]
        fp = sum(rows[other][label] for other in security_labels if other != label)
        fn = sum(rows[label].values()) - tp
        metrics[label] = {
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "false_positives": fp, "false_negatives_including_abstentions": fn,
        }
    eligible = sum(sum(row.values()) for row in rows.values())
    decisive = sum(row[verdict] for row in rows.values() for verdict in security_labels)
    correct = sum(rows[label][label] for label in security_labels)
    security_cases = [case for case in stable if labels[case]["kind"] == "security"]
    security_records = [record for record in records if record["case_id"] in security_cases]
    return {
        "case_count": len(stable), "round_count": len(records),
        "repeatability": ratio(sum(item is not None for item in stable.values()), len(stable)),
        "security_eligible_with_decisive_oracle": eligible, "security_decisive": decisive,
        "accuracy_among_decisive": ratio(correct, decisive),
        "decisive_coverage": ratio(decisive, eligible),
        "security_operational_failure_rate": ratio(
            sum(record["actual"]["state"] == "operational_failure" for record in security_records),
            len(security_records),
        ),
        "confusion_matrix": {label: dict(row) for label, row in rows.items()},
        "per_class": metrics, "per_check": per_check,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", required=True, type=Path)
    parser.add_argument("--pin-sha256")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    args.pin = args.pin.resolve()
    if args.output is not None:
        args.output = args.output.resolve()
    if args.pin.is_relative_to(ROOT):
        parser.error("The pin belongs outside the candidate tree")
    if args.pin_sha256 is None and args.output is None:
        raw = json_bytes(identity())
        with args.pin.open("xb") as stream:
            stream.write(raw)
        print(digest(raw))
        return
    if not args.pin_sha256 or args.output is None or args.output.is_relative_to(ROOT):
        parser.error("Replay requires the recorded pin digest and an output outside the candidate tree")
    pin = require_identity(args.pin, args.pin_sha256)
    sys.addaudithook(close_network)
    fixtures = json.loads((FIXTURE_DIR / "fixtures.json").read_bytes())
    oracle = json.loads((FIXTURE_DIR / "oracle.json").read_bytes())
    labels = oracle["labels"]
    if len({case["id"] for case in fixtures}) != len(fixtures) or {case["id"] for case in fixtures} != labels.keys():
        raise ValueError("Fixture/oracle case identities differ")

    records = []
    for round_number in range(1, 4):
        for case in fixtures:
            expected = labels[case["id"]]
            if (case["check"], case["kind"]) != (expected["check"], expected["kind"]):
                raise ValueError("Fixture and oracle scopes differ")
            started = time.perf_counter()
            timestamp = datetime.now(timezone.utc).isoformat()
            actual = run_case(case)
            records.append({
                "case_id": case["id"], "check_id": case["check"], "round": round_number,
                "fixture_version": "synthetic-v1", "fixture_sha256": digest(json_bytes(case)),
                "source_pin_sha256": args.pin_sha256, "oracle_version": oracle["version"],
                "time_utc": timestamp, "duration_seconds": time.perf_counter() - started,
                "raw_evidence": case, "expected": expected, "actual": actual,
            })

    output = args.output
    output.mkdir()
    contents = {
        "identity.json": json_bytes(pin),
        "records.json": json_bytes(records),
        "metrics.json": json_bytes(summarize(records, labels)),
    }
    for name, blob in contents.items():
        (output / name).write_bytes(blob)
    (output / "sha256-manifest.json").write_bytes(json_bytes({
        name: digest(blob) for name, blob in contents.items()
    }))
    print(contents["metrics.json"].decode(), end="")


if __name__ == "__main__":
    main()
