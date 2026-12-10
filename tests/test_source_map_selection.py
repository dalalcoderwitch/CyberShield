from unittest.mock import patch
from urllib.parse import urlparse

import pytest

from security_scanner import scanner
from security_scanner.report import scan_target

URL = "https://fixture.invalid/"
PIN = (urlparse(URL), "fixture.invalid", ["93.184.216.34"])


@pytest.mark.parametrize(
    "html, complete, expected_paths",
    [
        (b"<html></html>", True, []),
        (b'<script src="/demo.js"></script>', False, []),
        (b'<script src="/demo.js"></script>', True, ["/demo.js"]),
    ],
)
def test_selected_source_map_collection(html, complete, expected_paths):
    def primary(url, **kwargs):
        kwargs["validated_target_capture"]["target"] = PIN
        kwargs["disclosure_evidence_capture"].update(
            sample=html,
            sample_complete=complete,
            media_type="text/html",
        )
        return 200, {}, None

    missing = dict(
        status=404,
        complete=False,
        sample=b"",
        attempted=True,
        media_type="unknown",
        error=None,
    )

    with (
        patch("security_scanner.report._safe_get_response",
              side_effect=primary) as get,
        patch.object(scanner, "_safe_disclosure_get",
                     return_value=missing) as read,
        patch("security_scanner.report._safe_cors_preflight") as cors,
        patch("security_scanner.report._safe_http_redirect_probe") as redirect,
        patch("security_scanner.report._collect_public_security_files") as public,
    ):
        result = scan_target(
            URL,
            check_ids=["source_maps_exposure"],
            include_assessment_v1=True,
        )

    get.assert_called_once()
    cors.assert_not_called()
    redirect.assert_not_called()
    public.assert_not_called()

    assert get.call_args.kwargs["disclosure_body_sample"] is True
    assert [c.args[1] for c in read.call_args_list] == expected_paths
    assert [r["check_id"] for r in result["findings"]] == [
        "source_maps_exposure"
    ]
    assert [r["check_id"] for r in result["assessment_v1"]["results"]] == [
        "source_maps_exposure"
    ]
