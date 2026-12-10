from unittest.mock import patch
from urllib.parse import urlparse

import pytest

from security_scanner import scanner
from security_scanner.report import scan_target
from security_scanner.checks.disclosure_evidence import (
    SENSITIVE_PATHS, DIRECTORY_PATHS, PUBLIC_SECURITY_PATHS,
)

URL = "https://fixture.invalid/"
PIN = (urlparse(URL), "fixture.invalid", ["93.184.216.34"])
SENSITIVE = "sensitive_file_exposure"
DIRECTORY = "directory_listing"
PUBLIC = "public_security_files"

MISSING = dict(
    status=404,
    complete=False,
    sample=b"",
    attempted=True,
    media_type="unknown",
    error=None,
)


@pytest.mark.parametrize(
    "selection, expected_paths",
    [
        ([SENSITIVE], list(SENSITIVE_PATHS)),
        ([DIRECTORY], list(DIRECTORY_PATHS)),
        ([SENSITIVE, DIRECTORY],
         list(SENSITIVE_PATHS) + list(DIRECTORY_PATHS)),
        ([SENSITIVE, PUBLIC],
         list(SENSITIVE_PATHS) + list(PUBLIC_SECURITY_PATHS)),
        ([DIRECTORY, PUBLIC],
         list(DIRECTORY_PATHS) + list(PUBLIC_SECURITY_PATHS)),
        ([SENSITIVE, DIRECTORY, PUBLIC],
         list(SENSITIVE_PATHS) + list(DIRECTORY_PATHS)
         + list(PUBLIC_SECURITY_PATHS)),
    ],
)
def test_independent_disclosure_selection(selection, expected_paths):
    with (
        patch("security_scanner.report.resolve_target_with_status",
              return_value=(PIN, None)) as resolve,
        patch("security_scanner.report._safe_get_response") as primary,
        patch.object(scanner, "_safe_disclosure_get",
                     return_value=MISSING) as read,
        patch("security_scanner.report._safe_cors_preflight") as cors,
        patch("security_scanner.report._safe_http_redirect_probe") as redirect,
    ):
        result = scan_target(
            URL,
            check_ids=selection,
            include_assessment_v1=True,
        )

    resolve.assert_called_once()
    primary.assert_not_called()
    cors.assert_not_called()
    redirect.assert_not_called()

    assert [c.args[1] for c in read.call_args_list] == expected_paths
    assert read.call_count <= 13
    assert {r["check_id"] for r in result["findings"]} == set(selection)
    assert {
        r["check_id"] for r in result["assessment_v1"]["results"]
    } == set(selection)


def test_rejected_target_never_runs_disclosure_requests():
    with (
        patch("security_scanner.report.resolve_target_with_status",
              return_value=(None, "not_allowed")),
        patch("security_scanner.report._safe_get_response") as primary,
        patch.object(scanner, "_safe_disclosure_get") as read,
    ):
        result = scan_target(
            URL,
            check_ids=[SENSITIVE, DIRECTORY],
            include_assessment_v1=True,
        )

    primary.assert_not_called()
    read.assert_not_called()
    assert len(result["assessment_v1"]["results"]) == 2
    assert all(
        r["security_verdict"] is None
        for r in result["assessment_v1"]["results"]
    )


@pytest.mark.parametrize("primary_error", [None, "timeout"])
@pytest.mark.parametrize("include_public", [False, True])
def test_mixed_disclosure_selection(primary_error, include_public):
    selection = [SENSITIVE, DIRECTORY, "source_maps_exposure"]
    if include_public:
        selection.append(PUBLIC)

    def primary(url, **kwargs):
        kwargs["validated_target_capture"]["target"] = PIN
        if primary_error:
            return None, {}, primary_error
        kwargs["disclosure_evidence_capture"].update(
            sample=b'<script src="/demo.js"></script>',
            sample_complete=True,
            media_type="text/html",
        )
        return 200, {}, None

    with (
        patch("security_scanner.report.resolve_target_with_status",
              return_value=(PIN, None)),
        patch("security_scanner.report._safe_get_response",
              side_effect=primary) as get,
        patch.object(scanner, "_safe_disclosure_get",
                     return_value=MISSING) as read,
        patch("security_scanner.report._safe_cors_preflight") as cors,
        patch("security_scanner.report._safe_http_redirect_probe") as redirect,
    ):
        result = scan_target(
            URL,
            check_ids=selection,
            include_assessment_v1=True,
        )

    get.assert_called_once()
    cors.assert_not_called()
    redirect.assert_not_called()

    expected = list(SENSITIVE_PATHS)
    if primary_error is None:
        expected.append("/demo.js")
    expected += list(DIRECTORY_PATHS)
    if include_public:
        expected += list(PUBLIC_SECURITY_PATHS)

    actual = [c.args[1] for c in read.call_args_list]
    assert actual == expected
    assert len(actual) <= 13
    assert len(actual) == len(set(actual))
    assert {r["check_id"] for r in result["findings"]} == set(selection)
    assert {
        r["check_id"] for r in result["assessment_v1"]["results"]
    } == set(selection)


@pytest.mark.parametrize(
    "map_body, map_complete, expected_state",
    [
        (
            b'{"version":3,"sources":["demo.js"],"names":[],"mappings":"AAAA"}',
            True, "confirmed",
        ),
        (b"<html>Not a source map</html>", True, "reference_only"),
        (b'{"version":3', False, "reference_only"),
    ],
)
def test_full_disclosure_budget(map_body, map_complete, expected_state):
    def primary(url, **kwargs):
        kwargs["validated_target_capture"]["target"] = PIN
        kwargs["disclosure_evidence_capture"].update(
            sample=b'<script src="/demo.js"></script>',
            sample_complete=True,
            media_type="text/html",
        )
        return 200, {}, None

    def read_response(target, path, *args, **kwargs):
        if path == "/demo.js":
            return dict(
                MISSING,
                status=200,
                complete=True,
                sample=b"console.log('ok');\n//# sourceMappingURL=demo.js.map\n",
                media_type="application/javascript",
            )
        if path == "/demo.js.map":
            return dict(
                MISSING,
                status=200,
                complete=map_complete,
                sample=map_body,
                media_type="application/json",
            )
        return dict(MISSING)

    captured = []
    original = scanner._collect_disclosure_evidence

    def collect(*args, **kwargs):
        evidence = original(*args, **kwargs)
        captured.append(evidence)
        return evidence

    selection = [
        SENSITIVE, DIRECTORY, PUBLIC, "source_maps_exposure",
    ]

    with (
        patch("security_scanner.report.resolve_target_with_status",
              return_value=(PIN, None)),
        patch("security_scanner.report._safe_get_response",
              side_effect=primary) as get,
        patch.object(scanner, "_safe_disclosure_get",
                     side_effect=read_response) as read,
        patch("security_scanner.report._collect_disclosure_evidence",
              side_effect=collect),
        patch("security_scanner.report._safe_cors_preflight") as cors,
        patch("security_scanner.report._safe_http_redirect_probe") as redirect,
    ):
        result = scan_target(
            URL,
            check_ids=selection,
            include_assessment_v1=True,
        )

    expected = (
        list(SENSITIVE_PATHS)
        + ["/demo.js", "/demo.js.map"]
        + list(DIRECTORY_PATHS)
        + list(PUBLIC_SECURITY_PATHS)
    )

    actual = [c.args[1] for c in read.call_args_list]

    get.assert_called_once()
    cors.assert_not_called()
    redirect.assert_not_called()

    assert actual == expected
    assert len(actual) == 13
    assert len(set(actual)) == 13

    assert len(captured) == 1
    assert captured[0].source_map_state == expected_state

    assert {r["check_id"] for r in result["findings"]} == set(selection)
    assert {
        r["check_id"] for r in result["assessment_v1"]["results"]
    } == set(selection)


@pytest.mark.parametrize(
    "check_id, scenario, expected_status",
    [
        (SENSITIVE, "positive", "warning"),
        (SENSITIVE, "negative", "passed"),
        (SENSITIVE, "uncertain", "not_verified"),
        (DIRECTORY, "positive", "warning"),
        (DIRECTORY, "negative", "passed"),
        (DIRECTORY, "uncertain", "not_verified"),
        ("source_maps_exposure", "positive", "warning"),
        ("source_maps_exposure", "negative", "passed"),
        ("source_maps_exposure", "uncertain", "not_verified"),
    ],
)
def test_selected_disclosure_verdict(check_id, scenario, expected_status):
    def primary(url, **kwargs):
        kwargs["validated_target_capture"]["target"] = PIN
        kwargs["disclosure_evidence_capture"].update(
            sample=(
                b"<html></html>" if scenario == "negative"
                else b'<script src="/demo.js"></script>'
            ),
            sample_complete=scenario != "uncertain",
            media_type="text/html",
        )
        return 200, {}, None

    def read_response(target, path, *args, **kwargs):
        if scenario == "negative":
            return dict(MISSING)

        if scenario == "uncertain":
            return dict(MISSING, status=403)

        if check_id == SENSITIVE and path == "/.env":
            return dict(
                MISSING,
                status=200,
                complete=True,
                sample=(
                    b"DB_HOST=fixture.invalid\n"
                    b"DB_PASSWORD=synthetic-test-value\n"
                    b"APP_KEY=synthetic-test-key\n"
                ),
                media_type="text/plain",
            )

        if check_id == DIRECTORY and path == "/uploads/":
            return dict(
                MISSING,
                status=200,
                complete=True,
                sample=(
                    b"<html><head><title>Index of /uploads/</title>"
                    b"</head><body><h1>Index of /uploads/</h1>"
                    b'<a href="../">Parent Directory</a>'
                    b'<a href="fixture.txt">fixture.txt</a>'
                    b"</body></html>"
                ),
                media_type="text/html",
            )

        if path == "/demo.js":
            return dict(
                MISSING,
                status=200,
                complete=True,
                sample=b"//# sourceMappingURL=demo.js.map\n",
                media_type="application/javascript",
            )

        if path == "/demo.js.map":
            return dict(
                MISSING,
                status=200,
                complete=True,
                sample=(
                    b'{"version":3,"sources":["demo.js"],'
                    b'"names":[],"mappings":"AAAA"}'
                ),
                media_type="application/json",
            )

        return dict(MISSING)

    with (
        patch("security_scanner.report.resolve_target_with_status",
              return_value=(PIN, None)),
        patch("security_scanner.report._safe_get_response",
              side_effect=primary) as get,
        patch.object(scanner, "_safe_disclosure_get",
                     side_effect=read_response),
    ):
        result = scan_target(
            URL,
            check_ids=[check_id],
            include_assessment_v1=True,
        )

    if check_id == "source_maps_exposure":
        get.assert_called_once()
    else:
        get.assert_not_called()

    findings = result["findings"]
    assert len(findings) == 1
    assert findings[0]["check_id"] == check_id
    assert findings[0]["status"] == expected_status

    rows = result["assessment_v1"]["results"]
    assert len(rows) == 1
    row = rows[0]

    if scenario == "negative":
        assert row["security_verdict"] == "PASS"
    elif scenario == "uncertain":
        assert row["security_verdict"] is None
    else:
        assert row["security_verdict"] != "PASS"
        assert not (
            row["security_verdict"] == "VULNERABILITY"
            and row["verification_level"] == "confirmed"
        )

    if check_id == SENSITIVE and scenario == "positive":
        assert findings[0]["verification"] == "potential"

    assert "synthetic-test-value" not in str(result)
    assert "synthetic-test-key" not in str(result)


@pytest.mark.parametrize("collector_failure", [False, True])
def test_disclosure_deadline_and_failure(collector_failure):
    import time

    deadline = time.monotonic() + 10
    selection = [SENSITIVE, DIRECTORY]

    options = (
        {"side_effect": RuntimeError("synthetic disclosure failure")}
        if collector_failure
        else {"wraps": scanner._collect_disclosure_evidence}
    )

    with (
        patch("security_scanner.report.resolve_target_with_status",
              return_value=(PIN, None)) as resolve,
        patch("security_scanner.report._collect_disclosure_evidence",
              **options) as collect,
        patch.object(scanner, "_safe_disclosure_get",
                     return_value=MISSING) as read,
        patch("security_scanner.report._safe_get_response") as get,
    ):
        result = scan_target(
            URL,
            check_ids=selection,
            include_assessment_v1=True,
            deadline=deadline,
        )

    assert resolve.call_args.kwargs["deadline"] == deadline
    assert collect.call_args.kwargs["deadline"] == deadline
    get.assert_not_called()

    if collector_failure:
        read.assert_not_called()
    else:
        assert read.call_count == 8

    rows = result["assessment_v1"]["results"]
    assert {r["check_id"] for r in rows} == set(selection)

    if collector_failure:
        assert all(r["security_verdict"] is None for r in rows)
    else:
        assert all(r["security_verdict"] == "PASS" for r in rows)

    assert "synthetic disclosure failure" not in str(result)


@pytest.mark.parametrize("include_public", [False, True])
def test_mixed_disclosure_failure_is_not_retried(include_public):
    selection = [SENSITIVE, DIRECTORY, "source_maps_exposure"]
    if include_public:
        selection.append(PUBLIC)

    def primary(url, **kwargs):
        kwargs["validated_target_capture"]["target"] = PIN
        kwargs["disclosure_evidence_capture"].update(
            sample=b'<script src="/demo.js"></script>',
            sample_complete=True,
            media_type="text/html",
        )
        return 200, {}, None

    with (
        patch("security_scanner.report.resolve_target_with_status",
              return_value=(PIN, None)),
        patch("security_scanner.report._safe_get_response",
              side_effect=primary),
        patch("security_scanner.report._collect_disclosure_evidence",
              side_effect=RuntimeError("synthetic collection failure")) as collect,
        patch.object(scanner, "_safe_disclosure_get",
                     return_value=MISSING),
    ):
        result = scan_target(
            URL,
            check_ids=selection,
            include_assessment_v1=True,
        )

    collect.assert_called_once()

    rows = {
        row["check_id"]: row
        for row in result["assessment_v1"]["results"]
    }

    assert set(rows) == set(selection)

    for check_id in (SENSITIVE, DIRECTORY, "source_maps_exposure"):
        assert rows[check_id]["security_verdict"] is None

    assert "synthetic collection failure" not in str(result)
