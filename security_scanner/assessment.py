"""Versioned, evidence-scoped interpretation of the existing scanner report."""

import re

from .checks.header_checks import _parse_permissions_policy_dictionary
from .checks.registry import CHECK_DEFINITIONS

_VERDICTS = ("PASS", "SECURITY_MISCONFIGURATION", "VULNERABILITY")
_STATES = ("completed", "inconclusive", "operational_failure", "not_applicable", "not_run")
_TRANSPORT_ERRORS = {"timeout", "connection", "dns_timeout", "dns_error", "dns_capacity", "internal"}
_TLS_METADATA_CHECKS = {"tls_certificate_expiry", "tls_certificate_chain", "tls_protocol_config"}
_REDIRECT_CHECKS = {"http_to_https_redirect", "redirect_destination_safety"}
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_COOKIE_CHECKS = {"cookie_secure", "cookie_httponly", "cookie_samesite"}
_DNS_CHECKS = {"dns_spf", "dns_dmarc", "dnssec", "subdomain_takeover_indicators"}
_REGISTERED_CHECK_IDS = frozenset(definition.check_id for definition in CHECK_DEFINITIONS)

# Each scope is a product claim about the examined evidence only.
_SCOPES = {
    "https_connection": "verified_https_response",
    "header_hsts": "response_hsts_positive_max_age",
    "header_csp": "response_enforcement_header_with_supported_directive",
    "header_x_content_type_options": "response_nosniff_header",
    "header_x_frame_options": "response_x_frame_options_token",
    "tls_certificate_expiry": "observed_verified_leaf_validity_and_renewal_window",
    "tls_certificate_chain": "verified_handshake_chain_availability",
    "tls_protocol_config": "observed_tls_negotiation",
    "http_to_https_redirect": "http_root_upgrade",
    "redirect_destination_safety": "http_first_hop_destination_policy",
    "header_referrer_policy": "response_referrer_policy",
    "header_permissions_policy": "response_geolocation_disabled",
    "cookie_secure": "secure_flag_on_observed_cookies",
    "cookie_httponly": "httponly_flag_on_observed_cookies",
    "cookie_samesite": "explicit_samesite_on_observed_cookies",
    "cors_misconfiguration": "observed_preflight_combination",
    "open_redirect": "observed_first_hop_origin",
    "sensitive_file_exposure": "fixed_path_content_signature",
    "source_maps_exposure": "observed_source_map_publication",
    "directory_listing": "fixed_path_listing_markers",
    "server_information_disclosure": "observed_header_disclosure_categories",
    "error_information_disclosure": "original_error_response_signatures",
    "public_security_files": "security_txt_presence_at_fixed_paths",
    "dns_spf": "direct_spf_record_policy",
    "dns_dmarc": "direct_dmarc_record_policy",
    "dnssec": "resolver_dnssec_indicators",
    "subdomain_takeover_indicators": "observed_dangling_dns_indicator",
    "cache_security": "response_cache_directive_policy",
    "xss_passive_indicators": "bounded_static_html_indicator",
    "sqli_passive_indicators": "bounded_database_error_indicator",
}
_CONFIGURATION_WARNINGS = _COOKIE_CHECKS | {
    "header_hsts", "header_x_content_type_options", "header_x_frame_options",
    "header_referrer_policy", "tls_certificate_expiry", "tls_protocol_config",
    "http_to_https_redirect", "redirect_destination_safety",
    "dns_spf", "dns_dmarc",
}
_CONTEXT_REQUIRED = {
    "open_redirect", "source_maps_exposure", "directory_listing",
    "server_information_disclosure", "error_information_disclosure",
    "cors_misconfiguration", "cache_security", "dnssec",
}
_INDICATORS = {
    "sensitive_file_exposure", "subdomain_takeover_indicators",
    "xss_passive_indicators", "sqli_passive_indicators",
}
_SCOPED_PASS = _CONFIGURATION_WARNINGS | {
    "https_connection", "tls_certificate_chain", "cors_misconfiguration",
    "sensitive_file_exposure", "source_maps_exposure", "directory_listing",
    "server_information_disclosure", "error_information_disclosure", "cache_security",
}
_CSP_DIRECTIVE = re.compile(r"[A-Za-z0-9-]+(?:[ \t]+[\x21-\x2b\x2d-\x3a\x3c-\x7e]+)*")
_CSP_NAMES = {"default-src", "script-src", "object-src", "base-uri", "frame-ancestors"}


def _header_decision(check_id, headers):
    if check_id == "header_csp":
        value = headers.get("content-security-policy")
        if value is None:
            reason = (
                "csp_report_only"
                if headers.get("content-security-policy-report-only")
                else "csp_enforcement_header_missing"
            )
            return "completed", "SECURITY_MISCONFIGURATION", reason
        if not isinstance(value, str) or not value.strip() or len(value) > 16384:
            return "inconclusive", None, "csp_evidence_invalid"
        supported = False
        for policy in value.split(","):
            directives = [part.strip(" \t") for part in policy.split(";") if part.strip(" \t")]
            if not directives or any(not _CSP_DIRECTIVE.fullmatch(item) for item in directives):
                return "inconclusive", None, "csp_evidence_invalid"
            supported |= any(
                len(item.split()) > 1 and item.split()[0].lower() in _CSP_NAMES
                for item in directives
            )
        if supported:
            return "completed", "PASS", "csp_enforcement_directive_observed"
        return "inconclusive", None, "csp_supported_directive_unobserved"

    value = headers.get("permissions-policy")
    if value is None:
        return "completed", "SECURITY_MISCONFIGURATION", "permissions_policy_missing"
    try:
        summary = _parse_permissions_policy_dictionary((value,))
    except (TypeError, ValueError):
        return "inconclusive", None, "permissions_policy_malformed"
    if summary["ignored_members"] or summary["invalid_report_to_count"] or summary["duplicate_members"]:
        return "inconclusive", None, "permissions_policy_ambiguous"
    if "geolocation" in summary["disabled_features"]:
        return "completed", "PASS", "geolocation_explicitly_disabled"
    return "completed", "SECURITY_MISCONFIGURATION", "geolocation_not_explicitly_disabled"


def _classify(
    check_id, finding, headers, http_status, response_error, probe_error, dns_error, cors_error,
    redirect_status, redirect_location_present, public_file_results, verified_tls_observation, cors_probe_observed,
):
    if finding is None:
        return "not_run", None, "check_not_requested"

    if check_id not in _DNS_CHECKS and response_error in {"invalid", "not_allowed"}:
        return "not_run", None, "target_rejected"

    independent_redirect = check_id in _REDIRECT_CHECKS and (redirect_status is not None or probe_error)
    independent_tls = check_id in _TLS_METADATA_CHECKS and verified_tls_observation
    independent_cors = check_id == "cors_misconfiguration" and (cors_probe_observed or cors_error is not None)
    independent_public = check_id == "public_security_files" and bool(public_file_results)
    independent = independent_redirect or independent_tls or independent_cors or independent_public
    if check_id not in _DNS_CHECKS and not independent and response_error is not None:
        if response_error in {"invalid", "not_allowed"}:
            return "not_run", None, "target_rejected"
        if response_error in _TRANSPORT_ERRORS:
            return "operational_failure", None, "shared_response_collection_failed"
        if response_error == "tls":
            if check_id == "https_connection":
                return "completed", "SECURITY_MISCONFIGURATION", "certificate_verification_failed"
            return "inconclusive", None, "tls_verification_evidence_insufficient"
    if check_id in _REDIRECT_CHECKS and probe_error in _TRANSPORT_ERRORS:
        return "operational_failure", None, "redirect_probe_failed"
    if check_id == "redirect_destination_safety" and dns_error in _TRANSPORT_ERRORS:
        return "operational_failure", None, "destination_dns_failed"
    if check_id == "cors_misconfiguration" and cors_error in _TRANSPORT_ERRORS:
        return "operational_failure", None, "cors_probe_failed"

    if check_id in _REDIRECT_CHECKS:
        if redirect_status in _REDIRECT_STATUSES and not redirect_location_present:
            return "inconclusive", None, "redirect_location_unavailable"
        if check_id == "redirect_destination_safety" and redirect_status is not None and redirect_status not in _REDIRECT_STATUSES:
            return "not_applicable", None, "no_redirect_observed"

    status = finding["status"]
    if status == "error" or finding.get("finding_type") == "operational_error":
        return "operational_failure", None, "check_execution_failed"
    if status == "skipped":
        if check_id in _DNS_CHECKS and finding.get("verification") == "not_applicable":
            return "not_applicable", None, "dns_check_requires_hostname"
        if check_id in _COOKIE_CHECKS or check_id == "error_information_disclosure" or (
            check_id == "open_redirect" and http_status is not None
        ):
            return "not_applicable", None, "observed_response_outside_check_scope"
        return "inconclusive", None, "legacy_skip_reason_unresolved"

    if check_id not in _DNS_CHECKS and not independent and http_status is not None:
        if type(http_status) is not int or not 100 <= http_status <= 599:
            return "inconclusive", None, "http_status_invalid"

    if check_id == "https_connection" and status == "passed" and http_status is None:
        return "inconclusive", None, "https_response_status_unavailable"
    if check_id in {"header_csp", "header_permissions_policy"}:
        if http_status is None:
            return "inconclusive", None, "response_headers_unavailable"
        return _header_decision(check_id, headers)
    if check_id == "public_security_files":
        security_results = [
            (code, state, media)
            for code, kind, state, media in public_file_results
            if kind == "security"
        ]
        if len(security_results) > 2:
            return "inconclusive", None, "security_txt_location_evidence_incomplete"
        if any(
            type(code) is int and code == 200
            and state == "present" and media == "text/plain"
            for code, state, media in security_results
        ):
            return "completed", "PASS", "security_txt_text_response_observed"
        if len(security_results) == 2 and all(
            type(code) is int and code in {404, 410} and state == "not_found"
            for code, state, media in security_results
        ):
            return "completed", "SECURITY_MISCONFIGURATION", "security_txt_absent_at_required_paths"
        return "inconclusive", None, "security_txt_location_evidence_incomplete"
    if check_id == "sqli_passive_indicators" and status in {"passed", "warning"}:
        if type(http_status) is not int or not 400 <= http_status <= 599:
            return "inconclusive", None, "error_response_status_unavailable"
        if status == "passed":
            return "completed", "PASS", "no_database_error_indicator_observed"
    if status == "passed" and check_id in _SCOPED_PASS:
        return "completed", "PASS", "scoped_requirement_satisfied"
    if status == "warning":
        if check_id in _CONFIGURATION_WARNINGS:
            return "completed", "SECURITY_MISCONFIGURATION", "scoped_policy_violation_observed"
        if check_id in _INDICATORS:
            return "completed", "VULNERABILITY", "potential_indicator_observed"
    if check_id in _CONTEXT_REQUIRED:
        return "inconclusive", None, "additional_policy_or_attribution_required"
    return "inconclusive", None, "insufficient_evidence"


def _selected_check_ids(check_ids):
    if check_ids is None:
        return _REGISTERED_CHECK_IDS
    if not isinstance(check_ids, (list, tuple)):
        raise TypeError("check_ids must be a list or tuple of strings")
    if not check_ids:
        raise ValueError("check_ids must not be empty")
    if any(not isinstance(check_id, str) or not check_id for check_id in check_ids):
        raise TypeError("each check ID must be a non-empty string")
    selected = frozenset(check_ids)
    unknown = selected - _REGISTERED_CHECK_IDS
    if unknown:
        raise ValueError("Unknown check IDs: " + ", ".join(sorted(unknown)))
    return selected


def build_assessment(
    findings, *, headers, http_status, response_error=None, probe_error=None,
    dns_error=None, cors_error=None, redirect_status=None, redirect_location_present=False,
    public_file_results=(), verified_tls_observation=False, cors_probe_observed=False, check_ids=None,
):
    """Assess collected evidence for all checks or an explicit nonempty selection.

    Duplicate selections collapse to one row. Results follow registry order and
    summary counts describe the returned rows. This function performs no collection.
    """
    selected = _selected_check_ids(check_ids)
    by_id = {finding["check_id"]: finding for finding in findings}
    if len(by_id) != len(findings):
        raise ValueError("Duplicate findings cannot be classified")
    if by_id.keys() - _REGISTERED_CHECK_IDS:
        raise ValueError("Unregistered findings cannot be classified")
    headers = {str(name).lower(): value for name, value in (headers or {}).items()}
    state_counts = dict.fromkeys(_STATES, 0)
    verdict_counts = dict.fromkeys(_VERDICTS, 0)
    vulnerability_counts = {"POTENTIAL": 0, "CONFIRMED": 0}
    results = []
    for definition in CHECK_DEFINITIONS:
        check_id = definition.check_id
        if check_id not in selected:
            continue
        finding = by_id.get(check_id)
        state, verdict, reason = _classify(
            check_id, finding, headers, http_status, response_error, probe_error, dns_error, cors_error,
            redirect_status, redirect_location_present, public_file_results, verified_tls_observation, cors_probe_observed,
        )
        level = "POTENTIAL" if verdict == "VULNERABILITY" else "CONFIRMED" if verdict else None
        state_counts[state] += 1
        if verdict:
            verdict_counts[verdict] += 1
        if verdict == "VULNERABILITY":
            vulnerability_counts[level] += 1
        results.append({
            "check_id": check_id,
            "assessment_state": state,
            "security_verdict": verdict,
            "verification_level": level,
            "reason_code": reason,
            "evidence_scope": _SCOPES[check_id],
            "applicability": (
                "applicable" if state == "completed" else
                "not_applicable" if state == "not_applicable" else "undetermined"
            ),
            "severity": (
                "low" if verdict == "SECURITY_MISCONFIGURATION" and check_id in
                {"header_csp", "header_permissions_policy"} else
                finding["severity"] if verdict and verdict != "PASS" else "info" if verdict else None
            ),
            "confidence": (
                "low" if verdict == "VULNERABILITY" else finding["confidence"] if verdict else None
            ),
        })
    return {
        "version": 1,
        "policy_version": "cybershield-observation-v1",
        "summary": {
            "total": len(results), "assessment_states": state_counts, "security_verdicts": verdict_counts,
            "vulnerabilities": vulnerability_counts,
        },
        "results": results,
    }
