from types import SimpleNamespace
from urllib.parse import urlparse
from unittest.mock import patch

import pytest

from security_scanner import scanner
from security_scanner.checks.disclosure_evidence import DIRECTORY_PATHS
from security_scanner.checks.disclosure_evidence import DisclosureEvidence
from security_scanner.checks.evidence import EvidenceCollection
from security_scanner.checks.registry import CHECK_DEFINITIONS
from security_scanner.checks.response_runner import evaluate_week3_evidence
from security_scanner.report import _SELECTABLE_CHECK_IDS


@pytest.mark.parametrize(("length", "body", "complete"), [
    ("8", b"part", False),
    ("2", b"over", False),
    ("-1", b"", False),
    ("bogus", b"", False),
    ("3, 5", b"abc", False),
    ("+3", b"abc", False),
    ("4", b"data", True),
    ("0", b"", True),
    (None, b"data", True),
])
def test_eof_requires_agreement_with_declared_length(length, body, complete):
    remaining = iter([body] if body else [])

    def stream(amt, decode_content):
        yield from remaining

    response = SimpleNamespace(
        headers={} if length is None else {"Content-Length": length},
        raw=SimpleNamespace(stream=stream),
    )
    assert scanner._read_bounded_identity_sample(response, 16) == (body, complete)


def test_oversized_chunk_cannot_qualify_at_declared_byte_limit():
    response = SimpleNamespace(headers={"Content-Length": "4"},
                               raw=SimpleNamespace(stream=lambda **_: iter([b"abcde"])))
    assert scanner._read_bounded_identity_sample(response, 4) == (b"abcd", False)


def test_ambiguous_framing_prevents_body_read():
    response = SimpleNamespace(headers={"Content-Length": "4", "Transfer-Encoding": "chunked"},
                               raw=SimpleNamespace(stream=lambda **_: pytest.fail("unexpected read")))
    assert scanner._read_bounded_identity_sample(response, 16) == (b"", False)


def test_late_chunk_is_discarded_before_consuming_another_chunk():
    now = 1.0
    def stream(**_):
        nonlocal now
        yield b"first"
        now = 2.0
        yield b"late"
        pytest.fail("unexpected read after deadline")

    response = SimpleNamespace(headers={}, raw=SimpleNamespace(stream=stream))
    with patch.object(scanner.time, "monotonic", side_effect=lambda: now):
        assert scanner._read_bounded_identity_sample(response, 32, deadline=2) == (b"", False)


@pytest.mark.parametrize(("status", "complete"), [(200, False), (206, True)])
def test_partial_listing_sample_is_inconclusive(status, complete):
    target = (urlparse("https://fixture.invalid/"), "fixture.invalid", ["93.184.216.34"])

    def read(_target, path, **_):
        if path in DIRECTORY_PATHS:
            return dict(status=status, complete=complete, sample=b"<h1>Index of /</h1>",
                        attempted=True, media_type="text/html")
        return dict(status=404, complete=False, sample=b"", attempted=True, media_type="unknown")

    with patch.object(scanner, "_safe_disclosure_get", side_effect=read):
        evidence = scanner._collect_disclosure_evidence(target, None, {})
    assert evidence.directory_results == ((status, "unknown"),) * len(DIRECTORY_PATHS)


def test_partial_referring_document_cannot_qualify_source_map_absence():
    target = (urlparse("https://fixture.invalid/"), "fixture.invalid", ["93.184.216.34"])
    capture = dict(sample=b'<script src="/demo.js"></script>', sample_complete=False,
                   media_type="text/html")
    asset = dict(status=200, complete=True, sample=b"", attempted=True,
                 media_type="application/javascript")
    missing = dict(status=404, complete=False, sample=b"", attempted=True, media_type="unknown")
    with patch.object(scanner, "_safe_disclosure_get",
                      side_effect=lambda _, path, **kw: asset if path == "/demo.js" else missing) as read:
        evidence = scanner._collect_disclosure_evidence(target, 200, capture)
    assert evidence.source_map_state == "unknown"
    assert "/demo.js" not in [call.args[1] for call in read.call_args_list]


def test_every_registered_check_has_an_explicit_collection_disposition():
    unsupported = {"sensitive_file_exposure", "source_maps_exposure", "directory_listing",
                   "subdomain_takeover_indicators"}
    registered = {definition.check_id for definition in CHECK_DEFINITIONS}
    assert _SELECTABLE_CHECK_IDS.isdisjoint(unsupported)
    assert _SELECTABLE_CHECK_IDS | unsupported == registered


@pytest.mark.parametrize("reference", ["/demo.js?", "/demo.js?v=1", "/demo.js?x=1#section"])
def test_query_bearing_asset_is_never_replaced_by_a_path_only_request(reference):
    target = (urlparse("https://fixture.invalid/"), "fixture.invalid", ["93.184.216.34"])
    capture = dict(sample=f'<script src="{reference}"></script>'.encode(), sample_complete=True,
                   media_type="text/html")
    missing = dict(status=404, complete=False, sample=b"", attempted=True, media_type="unknown")
    with patch.object(scanner, "_safe_disclosure_get", return_value=missing) as read:
        evidence = scanner._collect_disclosure_evidence(target, 200, capture)
    assert evidence.source_map_state == "unknown"
    assert not any(call.args[1].startswith("/demo.js") for call in read.call_args_list)


def test_read_finished_after_deadline_is_discarded_and_later_requests_are_omitted():
    now = 1.0
    reads = []

    def read(_target, path, **options):
        nonlocal now
        reads.append((path, options))
        now += 1
        return dict(status=200, complete=True, sample=b"private fixture", attempted=True,
                    media_type="text/plain")

    with patch.object(scanner.time, "monotonic", side_effect=lambda: now):
        with patch.object(scanner, "_safe_disclosure_get", side_effect=read):
            evidence = scanner._collect_public_security_files(object(), deadline=3.0)
    assert len(reads) == 2
    assert all(options == dict(deadline=3.0, limit=4096, timeout_seconds=3.0)
               for _, options in reads)
    assert [row[2] for row in evidence] == ["present", "unknown", "unknown"]
    assert b"private fixture" not in repr(evidence).encode()


@pytest.mark.parametrize(("check", "observations"), [
    ("sensitive_file_exposure", {"sensitive_results": ((None, "not_found", None),) * 6}),
    ("directory_listing", {"directory_results": ((403, "not_found"), (404, "not_found"))}),
    ("directory_listing", {"directory_results": ((206, "listing"), (200, "not_listing"))}),
])
def test_inconsistent_status_and_category_cannot_establish_a_verdict(check, observations):
    evidence = EvidenceCollection(http_status=200, tls_verified=True,
                                  disclosure_evidence=DisclosureEvidence(**observations))
    finding = next(row for row in evaluate_week3_evidence(evidence) if row.check_id == check)
    assert finding.status == "not_verified"
