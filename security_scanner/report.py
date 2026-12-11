import time
from dataclasses import replace
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit, urljoin
from uuid import uuid4

from .assessment import _selected_check_ids, build_assessment
from .checks.execution_policy import (
    SUPPLEMENTAL_DISCLOSURE_IDS, build_execution_plan,
)
from .scanner import _safe_get_response, _safe_http_redirect_probe, _safe_cors_preflight, _resolve_redirect_location_addresses, _collect_disclosure_evidence, check_security_headers
from .scanner import _collect_public_security_files, _validate_resolved_target, resolve_target_with_status

from .checks.correlation import CORRELATION_RULES_VERSION, safe_correlate_findings
from .checks.context import CheckContext
from .checks.disclosure_evidence import DisclosureEvidence
from .checks.evidence import EvidenceCollection
from .checks.response_runner import (
    evaluate_week3_evidence,
    evaluate_cache_evidence,
    evaluate_passive_evidence,
    evaluate_selected_response_policy,
    evaluate_shared_week3_checks,
)
from .checks.dns_checks import evaluate_dmarc_domain, evaluate_spf_domain
from .checks.dnssec_checks import evaluate_dnssec_domain
from .checks.takeover_checks import evaluate_takeover_domain
from .checks.result import CheckResult
from .checks.registry import CHECK_DEFINITIONS


ENGINE_VERSION = "1.0.0"

HEADER_CHECKS = [
    {
        "key": "HSTS",
        "check_id": "header_hsts",
        "title": "حماية النقل عبر HTTPS (HSTS)",
        "header": "Strict-Transport-Security",
        "severity": "medium",
        "recommendation": (
            "أضيفي ترويسة Strict-Transport-Security "
            "بإعداد max-age مناسب، وراجعي الخيارات الإضافية "
            "قبل تفعيلها."
        ),
    },
    {
        "key": "CSP",
        "check_id": "header_csp",
        "title": "سياسة أمن المحتوى (CSP)",
        "header": "Content-Security-Policy",
        "severity": "medium",
        "recommendation": (
            "أضيفي سياسة Content-Security-Policy مناسبة، "
            "وراجعي مصادر الموارد والتعليمات المسموح بها."
        ),
    },
    {
        "key": "X-Content-Type-Options",
        "check_id": "header_x_content_type_options",
        "title": "منع تخمين نوع المحتوى",
        "header": "X-Content-Type-Options",
        "severity": "low",
        "recommendation": (
            "أضيفي X-Content-Type-Options بالقيمة nosniff."
        ),
    },
    {
        "key": "X-Frame-Options",
        "check_id": "header_x_frame_options",
        "title": "الحماية من تضمين الصفحة داخل إطار",
        "header": "X-Frame-Options",
        "severity": "medium",
        "recommendation": (
            "اضبطي X-Frame-Options على DENY أو SAMEORIGIN "
            "بحسب احتياج الموقع، وراجعي frame-ancestors "
            "ضمن CSP."
        ),
    },
]

_FOUNDATIONAL_CHECK_IDS = frozenset({"https_connection", *(item["check_id"] for item in HEADER_CHECKS)})
_DNS_POLICY_CHECK_IDS = frozenset({"dns_spf", "dns_dmarc", "dnssec", "subdomain_takeover_indicators"})
_TLS_POLICY_CHECK_IDS = frozenset({"tls_certificate_expiry", "tls_certificate_chain", "tls_protocol_config"})
_COOKIE_POLICY_CHECK_IDS = frozenset({"cookie_secure", "cookie_httponly", "cookie_samesite", "cache_security"})
_PASSIVE_BODY_CHECK_IDS = frozenset({"error_information_disclosure", "xss_passive_indicators", "sqli_passive_indicators"})
_PASSIVE_DISCLOSURE_CHECK_IDS = _PASSIVE_BODY_CHECK_IDS | {"server_information_disclosure"}
_REDIRECT_POLICY_CHECK_IDS = frozenset({"http_to_https_redirect", "redirect_destination_safety"})
_INDEPENDENT_HTTPS_CHECK_IDS = frozenset({"cors_misconfiguration", "public_security_files"})
_RESPONSE_POLICY_CHECK_IDS = _FOUNDATIONAL_CHECK_IDS | _TLS_POLICY_CHECK_IDS | _COOKIE_POLICY_CHECK_IDS | {
    "header_referrer_policy", "header_permissions_policy", "open_redirect",
} | _PASSIVE_DISCLOSURE_CHECK_IDS | SUPPLEMENTAL_DISCLOSURE_IDS
_SELECTABLE_CHECK_IDS = (
    _RESPONSE_POLICY_CHECK_IDS | _DNS_POLICY_CHECK_IDS | _REDIRECT_POLICY_CHECK_IDS | _INDEPENDENT_HTTPS_CHECK_IDS
)

REPORT_LIMITATIONS = [
    "هذا الفحص أولي ولا يمثل اختبار اختراق شاملًا.",
    "لا يتبع الماسح التحويلات تلقائيًا؛ تُفحص الاستجابة الأولى فقط.",
    "وجود ترويسة لا يثبت أن إعدادها آمن أو مناسب بالكامل.",
    "النتائج تخص الاستجابة التي تم فحصها وقد تختلف باختلاف المسار أو الخادم.",
    "يُعرض أصل HTTPS فقط؛ تُحذف بيانات الاعتماد والمسار والاستعلام والجزء fragment من رابط الهدف.",
]

REPORT_NOTICE = (
    "هذا التقرير تقييم أولي محدود، ولا يضمن أمان الموقع بالكامل."
)


def _safe_report_target_url(target_url: str) -> str:
    """
    تجهيز أصل رابط آمن للعرض في التقرير.

    يُحتفظ بمخطط HTTPS واسم المضيف فقط.
    تُحذف بيانات المستخدم والمسار والاستعلام والجزء fragment.
    إذا كان الرابط غير صالح أو غير مدعوم، لا نعيد قيمته الأصلية.
    """
    if not isinstance(target_url, str) or not target_url:
        return ""

    if any(
        ord(char) < 32 or ord(char) == 127
        for char in target_url
    ):
        return "[invalid target URL]"

    try:
        parsed = urlsplit(target_url)
        port = parsed.port
    except ValueError:
        return "[invalid target URL]"

    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
    ):
        return "[invalid target URL]"

    try:
        hostname = (
            parsed.hostname.encode("idna")
            .decode("ascii")
            .lower()
            .rstrip(".")
        )
    except UnicodeError:
        return "[invalid target URL]"

    if not hostname:
        return "[invalid target URL]"

    # وضع الأقواس حول IPv6 عند تكوين عنوان العرض.
    if ":" in hostname:
        safe_netloc = f"[{hostname}]"
    else:
        safe_netloc = hostname

    # لا نعرض المسار أو query أو fragment.
    return urlunsplit(
        (
            "https",
            safe_netloc,
            "",
            "",
            "",
        )
    )



def _make_finding(
    check_id: str,
    title: str,
    status: str,
    severity: str,
    confidence: str,
    evidence: str,
    explanation: str,
    recommendation: str,
    limitations: list[str],
) -> dict:
    """إنشاء نتيجة موحدة لفحص واحد."""

    return {
        "check_id": check_id,
        "title": title,
        "status": status,
        "severity": severity,
        "confidence": confidence,
        "evidence": evidence,
        "explanation": explanation,
        "recommendation": recommendation,
        "limitations": limitations,
    }


def _summarize(findings: list[dict]) -> dict:
    """حساب عدد النتائج لكل حالة."""

    statuses = (
        "passed",
        "warning",
        "not_verified",
        "error",
        "skipped",
    )

    summary = {status: 0 for status in statuses}

    for finding in findings:
        result_status = finding["status"]

        if result_status in summary:
            summary[result_status] += 1

    summary["total"] = len(findings)

    return summary



def _build_optional_proofgraph(observation):
    """Build a sanitized optional investigation without networking.

    A malformed or incomplete observation must not become
    a vulnerability claim or abort the main scanner report.
    """
    if observation is None:
        return None

    if getattr(observation, "state", None) not in (
        "reflected", "not_reflected"
    ):
        return None

    if (
        type(getattr(observation, "http_status", None)) is not int
        or observation.http_status != 200
    ):
        return None

    try:
        from .checks.proofgraph_investigation import (
            build_investigation_report,
        )

        data = build_investigation_report(
            observation
        ).to_dict()

        if data["outcome"] == "insufficient_evidence":
            return None

        if (
            data["vulnerability_confirmed"] is not False
            or data["xss_verification"] != "not_verified"
        ):
            return None

        return data

    except (ValueError, TypeError, AttributeError):
        return None


def _collect_redirect_policy(target, deadline, http_probe, redirect_dns, *, resolve_destination, capture_dns_error):
    if target is not None:
        probe_error = _safe_http_redirect_probe(target, deadline=deadline, capture=http_probe)
        if probe_error is not None:
            http_probe["error"] = probe_error
    if http_probe.get("status") not in (301, 302, 303, 307, 308) or not http_probe.get("location"):
        return
    try:
        destination = urljoin(http_probe["request_url"], http_probe["location"])
    except (TypeError, ValueError):
        return
    http_probe["destination"] = destination
    if not resolve_destination:
        return
    if capture_dns_error:
        answers = _resolve_redirect_location_addresses(destination, deadline=deadline, capture=redirect_dns)
    else:
        answers = _resolve_redirect_location_addresses(destination, deadline=deadline)
    if answers is not None:
        redirect_dns["addresses"] = answers


def _selected_dns_policy_findings(selected_checks, target, target_error, deadline, *, takeover_hostname=None):
    domain = target[1] if target is not None else None
    for check_id, title, evaluator in (
        ("dns_spf", "SPF policy", evaluate_spf_domain),
        ("dns_dmarc", "DMARC policy", evaluate_dmarc_domain),
        ("dnssec", "DNSSEC indicators", evaluate_dnssec_domain),
        ("subdomain_takeover_indicators", "Passive subdomain takeover indicators", evaluate_takeover_domain),
    ):
        if check_id not in selected_checks:
            continue
        if target_error in {"invalid", "not_allowed"}:
            continue
        try:
            if check_id == "subdomain_takeover_indicators" and target_error == "dns_error" and takeover_hostname:
                yield evaluator(takeover_hostname, deadline=deadline).to_dict()
                continue
            if target_error is None:
                yield evaluator(domain, deadline=deadline).to_dict()
                continue
        except Exception:
            pass
        yield CheckResult(
            check_id=check_id, title=title, status="error", severity="info", confidence="low",
            evidence="DNS policy evidence could not be collected.",
            explanation="The check has no security verdict.",
            recommendation="Review target resolution and DNS availability, then retry.",
        ).to_dict()


def normalize_execution_selection(check_ids):
    """Validate opt-in collector scope before any target resolution."""
    if check_ids is None:
        return None
    selected_checks = _selected_check_ids(check_ids)
    unsupported = selected_checks - _SELECTABLE_CHECK_IDS
    if unsupported:
        raise ValueError("Check IDs unavailable for selected collection: " + ", ".join(sorted(unsupported)))
    return selected_checks


def scan_target(
    target_url: str,
    resolved_target=None,
    deadline: float | None = None,
    include_expanded_checks: bool = False,
    include_active_reflection: bool = False,
    authorization_confirmed: bool = False,
    *,
    include_assessment_v1: bool = False,
    check_ids: list[str] | tuple[str, ...] | None = None,
) -> dict:
    """
    A nonempty check_ids sequence enables bounded, selected collection.

    تنفيذ الفحوصات المحددة وإرجاع تقرير منظم.

    لا يعني اكتمال إنشاء التقرير أن جميع الفحوصات نجحت.
    """
    if type(include_assessment_v1) is not bool:
        raise TypeError("include_assessment_v1 must be a bool")
    if type(include_expanded_checks) is not bool:
        raise TypeError("include_expanded_checks must be a bool")
    if type(include_active_reflection) is not bool:
        raise TypeError("include_active_reflection must be a bool")
    if type(authorization_confirmed) is not bool:
        raise TypeError("authorization_confirmed must be a bool")
    if check_ids is not None:
        build_execution_plan(
            check_ids,
            authorization_confirmed=authorization_confirmed,
        )
    selected_checks = normalize_execution_selection(check_ids)
    if selected_checks is not None and (include_expanded_checks or include_active_reflection):
        raise ValueError("Selected collection cannot be combined with expanded checks or active reflection")
    if include_active_reflection and not include_expanded_checks:
        raise ValueError("Active reflection requires expanded checks")
    if include_expanded_checks and not authorization_confirmed:
        raise PermissionError("Explicit authorization required")

    scanned_at = datetime.now(timezone.utc).isoformat()
    scan_id = str(uuid4())
    proofgraph_investigation = None

    safe_target_url = _safe_report_target_url(target_url)
    tls_metadata = {}
    redirect_dns = {}
    validated_target = {}
    http_probe = {}
    cookie_evidence = {}
    access_evidence = {}
    cors_evidence = {}
    disclosure_capture = {}
    disclosure_collection_error = None
    disclosure_evidence = None
    reflection_sample = b""
    reflection_complete = False
    reflection_media = "unknown"

    # يجب أن يبقى فحص الهدف داخل الماسح فعالًا،
    # حتى لو استُدعيت هذه الدالة مباشرةً خارج Flask.
    selected_dns = (selected_checks or frozenset()) & _DNS_POLICY_CHECK_IDS
    selected_redirect = (selected_checks or frozenset()) & _REDIRECT_POLICY_CHECK_IDS
    selected_independent_https = (selected_checks or frozenset()) & _INDEPENDENT_HTTPS_CHECK_IDS
    selected_target = selected_target_error = None
    selected_dns_diagnostics = {}
    if selected_checks is not None:
        primary_options = {}
        if selected_dns or selected_redirect or selected_independent_https:
            if resolved_target is None:
                if "subdomain_takeover_indicators" in selected_dns:
                    selected_target, selected_target_error = resolve_target_with_status(
                        target_url, deadline=deadline,
                        diagnostic_capture=selected_dns_diagnostics,
                    )
                else:
                    selected_target, selected_target_error = resolve_target_with_status(target_url, deadline=deadline)
            else:
                selected_target, selected_target_error = _validate_resolved_target(target_url, resolved_target)
            resolved_target = selected_target
        status_code, headers, error = None, {}, selected_target_error
        if resolved_target is not None:
            primary_options["resolved_target"] = resolved_target
        if deadline is not None:
            primary_options["deadline"] = deadline
        if selected_checks & _TLS_POLICY_CHECK_IDS:
            primary_options["tls_metadata"] = tls_metadata
        if selected_checks & _COOKIE_POLICY_CHECK_IDS:
            primary_options["cookie_evidence_capture"] = cookie_evidence
        if "open_redirect" in selected_checks:
            primary_options["access_evidence_capture"] = access_evidence
        if selected_checks & (_PASSIVE_DISCLOSURE_CHECK_IDS | SUPPLEMENTAL_DISCLOSURE_IDS):
            primary_options["validated_target_capture"] = validated_target
            primary_options["disclosure_evidence_capture"] = disclosure_capture
            primary_options["disclosure_body_sample"] = bool(selected_checks & (_PASSIVE_BODY_CHECK_IDS | {"source_maps_exposure"}))
        if selected_target_error is None and selected_checks & _RESPONSE_POLICY_CHECK_IDS:
            status_code, headers, error = _safe_get_response(target_url, **primary_options)
    elif deadline is None:
        if resolved_target is None:
            if include_expanded_checks:
                status_code, headers, error = _safe_get_response(
                    target_url,
                    tls_metadata=tls_metadata,
                    validated_target_capture=validated_target,
                    cookie_evidence_capture=cookie_evidence,
                    access_evidence_capture=access_evidence,
                    disclosure_evidence_capture=disclosure_capture,
                )
            else:
                status_code, headers, error = _safe_get_response(target_url)
        else:
            if include_expanded_checks:
                status_code, headers, error = _safe_get_response(
                    target_url,
                    resolved_target=resolved_target,
                    tls_metadata=tls_metadata,
                    validated_target_capture=validated_target,
                    cookie_evidence_capture=cookie_evidence,
                    access_evidence_capture=access_evidence,
                    disclosure_evidence_capture=disclosure_capture,
                )
            else:
                status_code, headers, error = _safe_get_response(target_url, resolved_target=resolved_target)
    elif resolved_target is None:
        if include_expanded_checks:
            status_code, headers, error = _safe_get_response(
                target_url,
                deadline=deadline,
                tls_metadata=tls_metadata,
                validated_target_capture=validated_target,
                cookie_evidence_capture=cookie_evidence,
                access_evidence_capture=access_evidence,
                disclosure_evidence_capture=disclosure_capture,
            )
        else:
            status_code, headers, error = _safe_get_response(target_url, deadline=deadline)
    else:
        if include_expanded_checks:
            status_code, headers, error = _safe_get_response(
                target_url,
                resolved_target=resolved_target,
                deadline=deadline,
                tls_metadata=tls_metadata,
                validated_target_capture=validated_target,
                cookie_evidence_capture=cookie_evidence,
                access_evidence_capture=access_evidence,
                disclosure_evidence_capture=disclosure_capture,
            )
        else:
            status_code, headers, error = _safe_get_response(target_url, resolved_target=resolved_target, deadline=deadline)
    findings = []

    # فحص HTTPS وTLS.
    if error is None:
        findings.append(
            _make_finding(
                check_id="https_connection",
                title="اتصال HTTPS والتحقق من شهادة TLS",
                status="passed",
                severity="info",
                confidence="high",
                evidence=(
                    "تم الاتصال والتحقق من TLS. "
                    f"رمز استجابة HTTP: {status_code}."
                ),
                explanation=(
                    "نجح الاتصال عبر HTTPS في هذا الطلب. "
                    "هذا لا يثبت سلامة الموقع بالكامل."
                ),
                recommendation=(
                    "حافظي على صلاحية شهادة TLS "
                    "واستمرار التحقق منها."
                ),
                limitations=[
                    "النتيجة تخص الاتصال والاستجابة اللذين تم فحصهما."
                ],
            )
        )
    else:
        https_severity = "medium" if error in {"invalid", "not_allowed", "tls"} else "info"
        https_confidence = "high"
        recommendation = (
            "\u062a\u062d\u0642\u0642\u064a \u0645\u0646 \u0635\u0644\u0627\u062d\u064a\u0629 \u0627\u0644\u0631\u0627\u0628\u0637 \u0648\u0625\u0645\u0643\u0627\u0646\u064a\u0629 \u0627\u0644\u0648\u0635\u0648\u0644 \u0648\u0635\u062d\u0629 \u0625\u0639\u062f\u0627\u062f TLS\u060c \u062b\u0645 \u0623\u0639\u064a\u062f\u064a \u0627\u0644\u0641\u062d\u0635."
        )

        if error == "invalid":
            https_status = "warning"
            explanation = (
                "\u0627\u0644\u0631\u0627\u0628\u0637 \u063a\u064a\u0631 \u0635\u0627\u0644\u062d \u0623\u0648 \u0644\u0627 \u064a\u0637\u0627\u0628\u0642 \u0642\u064a\u0648\u062f \u0627\u0644\u0641\u062d\u0635."
            )

        elif error == "not_allowed":
            https_status = "warning"
            explanation = (
                "\u0627\u0644\u0631\u0627\u0628\u0637 \u0635\u062d\u064a\u062d \u0645\u0646 \u0646\u0627\u062d\u064a\u0629 \u0627\u0644\u0635\u064a\u0627\u063a\u0629\u060c \u0644\u0643\u0646 \u0627\u0644\u0647\u062f\u0641 \u0645\u062d\u0638\u0648\u0631 \u0648\u0641\u0642 \u0633\u064a\u0627\u0633\u0629 \u0627\u0644\u062d\u0645\u0627\u064a\u0629."
            )
            recommendation = (
                "\u0627\u0633\u062a\u062e\u062f\u0645\u064a \u0647\u062f\u0641\u064b\u0627 \u0639\u0627\u0645\u064b\u0627 \u0648\u0645\u0633\u0645\u0648\u062d\u064b\u0627\u060c \u0648\u062a\u0623\u0643\u062f\u064a \u0645\u0646 \u0623\u0646\u0647 \u0644\u0627 \u064a\u0634\u064a\u0631 \u0625\u0644\u0649 \u0639\u0646\u0648\u0627\u0646 \u062f\u0627\u062e\u0644\u064a \u0623\u0648 \u0645\u062d\u0638\u0648\u0631."
            )

        elif error == "tls":
            https_status = "warning"
            explanation = (
                "\u062a\u0639\u0630\u0631 \u0627\u0644\u062a\u062d\u0642\u0642 \u0645\u0646 \u0634\u0647\u0627\u062f\u0629 TLS\u061b \u0644\u0645 \u064a\u064f\u0639\u062a\u0628\u0631 \u0627\u0644\u0627\u062a\u0635\u0627\u0644 \u0646\u0627\u062c\u062d\u064b\u0627."
            )

        elif error == "timeout":
            https_status = "error"
            explanation = (
                "\u0627\u0646\u062a\u0647\u062a \u0627\u0644\u0645\u0647\u0644\u0629 \u0627\u0644\u0632\u0645\u0646\u064a\u0629 \u0627\u0644\u0645\u0633\u0645\u0648\u062d\u0629 \u0642\u0628\u0644 \u0627\u0643\u062a\u0645\u0627\u0644 \u0627\u0644\u0627\u062a\u0635\u0627\u0644 \u0623\u0648 \u0627\u0644\u0627\u0633\u062a\u062c\u0627\u0628\u0629."
            )

        elif error == "dns_timeout":
            https_status = "error"
            https_severity = "info"
            explanation = (
                "\u0627\u0646\u062a\u0647\u062a \u0645\u0647\u0644\u0629 \u0627\u0646\u062a\u0638\u0627\u0631 DNS \u0642\u0628\u0644 \u0627\u0644\u062d\u0635\u0648\u0644 \u0639\u0644\u0649 \u0646\u062a\u064a\u062c\u0629\u061b \u0644\u0627 \u064a\u0639\u0646\u064a \u0630\u0644\u0643 \u0623\u0646 \u0627\u0644\u0631\u0627\u0628\u0637 \u063a\u064a\u0631 \u0635\u0627\u0644\u062d."
            )
            recommendation = (
                "\u062a\u062d\u0642\u0642\u064a \u0645\u0646 \u0633\u0631\u0639\u0629 \u0627\u0633\u062a\u062c\u0627\u0628\u0629 DNS \u0648\u0625\u0645\u0643\u0627\u0646\u064a\u0629 \u0627\u0644\u0648\u0635\u0648\u0644 \u0625\u0644\u0649 \u062e\u0627\u062f\u0645 \u0627\u0644\u0623\u0633\u0645\u0627\u0621\u060c \u062b\u0645 \u0623\u0639\u064a\u062f\u064a \u0627\u0644\u0641\u062d\u0635."
            )

        elif error == "dns_error":
            https_status = "error"
            https_severity = "info"
            explanation = (
                "\u062a\u0639\u0630\u0631 \u062d\u0644 \u0627\u0633\u0645 \u0627\u0644\u0646\u0637\u0627\u0642 \u0639\u0628\u0631 DNS\u061b \u0644\u0627 \u064a\u0645\u0643\u0646 \u0627\u0644\u062c\u0632\u0645 \u0628\u0623\u0646 \u0627\u0644\u0647\u062f\u0641 \u063a\u064a\u0631 \u0635\u0627\u0644\u062d."
            )
            recommendation = (
                "\u062a\u062d\u0642\u0642\u064a \u0645\u0646 \u0633\u062c\u0644 DNS \u0648\u0625\u0645\u0643\u0627\u0646\u064a\u0629 \u0627\u0644\u0648\u0635\u0648\u0644 \u0625\u0644\u0649 \u062e\u0627\u062f\u0645 \u0627\u0644\u0623\u0633\u0645\u0627\u0621\u060c \u062b\u0645 \u0623\u0639\u064a\u062f\u064a \u0627\u0644\u0641\u062d\u0635."
            )

        elif error == "dns_capacity":
            https_status = "error"
            https_severity = "info"
            https_confidence = "low"
            explanation = (
                "\u0644\u0645 \u062a\u062a\u0648\u0641\u0631 \u0633\u0639\u0629 DNS \u0644\u0628\u062f\u0621 \u0627\u0644\u062a\u062d\u0642\u0642 \u0645\u0646 \u0627\u0644\u0647\u062f\u0641\u061b \u0644\u0645 \u064a\u062a\u0645 \u062a\u0646\u0641\u064a\u0630 \u0641\u062d\u0635 \u0627\u0644\u0627\u062a\u0635\u0627\u0644."
            )
            recommendation = (
                "\u0623\u0639\u064a\u062f\u064a \u0627\u0644\u0645\u062d\u0627\u0648\u0644\u0629 \u0644\u0627\u062d\u0642\u064b\u0627 \u0628\u0639\u062f \u062a\u0648\u0641\u0631 \u0633\u0639\u0629 \u0644\u0641\u062d\u0648\u0635\u0627\u062a DNS."
            )

        else:
            https_status = "error"
            explanation = (
                "\u062a\u0639\u0630\u0631 \u0627\u0644\u0627\u062a\u0635\u0627\u0644 \u0628\u0627\u0644\u0645\u0648\u0642\u0639."
            )

        if error in {"timeout", "connection"} and tls_metadata.get("verified") is True:
            explanation = (
                "تم التحقق من شهادة TLS، لكن لم تكتمل استجابة HTTP ضمن شروط الفحص."
            )

        findings.append(
            _make_finding(
                check_id="https_connection",
                title="\u0627\u062a\u0635\u0627\u0644 HTTPS \u0648\u0627\u0644\u062a\u062d\u0642\u0642 \u0645\u0646 \u0634\u0647\u0627\u062f\u0629 TLS",
                status=https_status,
                severity=https_severity,
                confidence=https_confidence,
                evidence=(
                    "\u0644\u0645 \u064a\u0643\u062a\u0645\u0644 \u0627\u0644\u0641\u062d\u0635. "
                    f"\u0646\u0648\u0639 \u0627\u0644\u0646\u062a\u064a\u062c\u0629: {error}."
                ),
                explanation=explanation,
                recommendation=recommendation,
                limitations=[
                    "\u0644\u0645 \u064a\u062a\u0645 \u0627\u0644\u062d\u0635\u0648\u0644 \u0639\u0644\u0649 \u0627\u0633\u062a\u062c\u0627\u0628\u0629 \u0635\u0627\u0644\u062d\u0629 \u0644\u0641\u062d\u0635 \u0627\u0644\u062a\u0631\u0648\u064a\u0633\u0627\u062a."
                ],
            )
        )

    if error is None:
        header_results = check_security_headers(headers)

        security_header_names = {
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
        }

        normalized_headers = {}

        for key, value in headers.items():
            normalized_key = str(key).lower()

            if normalized_key not in security_header_names:
                continue

            normalized_value = str(value)

            if normalized_key in normalized_headers:
                normalized_headers[normalized_key] += ", " + normalized_value
            else:
                normalized_headers[normalized_key] = normalized_value

        for item in HEADER_CHECKS:
            header_name = item["header"]
            result = header_results[item["key"]]

            header_value = normalized_headers.get(
                header_name.lower()
            )

            header_is_present = bool(
                header_value is not None and header_value.strip()
            )

            if header_is_present:
                evidence = (
                    f"\u062a\u0645 \u0627\u0644\u0639\u062b\u0648\u0631 "
                    f"\u0639\u0644\u0649 \u0627\u0644\u062a\u0631\u0648\u064a\u0633\u0629 {header_name}. "
                    "\u0644\u0645 \u062a\u064f\u062f\u0631\u062c "
                    "\u0627\u0644\u0642\u064a\u0645\u0629 \u0627\u0644\u062e\u0627\u0645 "
                    "\u0641\u064a \u0627\u0644\u062a\u0642\u0631\u064a\u0631 "
                    "\u0644\u062a\u062c\u0646\u0628 \u0643\u0634\u0641 "
                    "\u0628\u064a\u0627\u0646\u0627\u062a \u0642\u062f "
                    "\u062a\u0643\u0648\u0646 \u062d\u0633\u0627\u0633\u0629."
                )
            else:
                evidence = (
                    f"\u0627\u0644\u062a\u0631\u0648\u064a\u0633\u0629 {header_name} "
                    "\u063a\u064a\u0631 \u0645\u0648\u062c\u0648\u062f\u0629 "
                    "\u0623\u0648 \u0641\u0627\u0631\u063a\u0629."
                )

            if item["key"] == "CSP":
                confidence = "medium"
                severity = item["severity"]
            elif result["status"] == "passed":
                confidence = "high"
                severity = "info"
            else:
                confidence = "high"
                severity = item["severity"]
            explanation = result["message"]


            if item["key"] == "HSTS" and header_value:
                explanation += (
                    " هذا فحص أولي لقيمة max-age فقط."
                )

            findings.append(
                _make_finding(
                    check_id=item["check_id"],
                    title=item["title"],
                    status=result["status"],
                    severity=severity,
                    confidence=confidence,
                    evidence=evidence,
                    explanation=explanation,
                    recommendation=item["recommendation"],
                    limitations=[
                        "تم تقييم ترويسة الاستجابة الأولى فقط.",
                        "وجود الترويسة لا يثبت فعالية إعدادها بالكامل.",
                    ],
                )
            )

    else:
        # لا نعتبر الترويسات ناجحة أو مفقودة عند تعذر فحصها.
        for item in HEADER_CHECKS:
            findings.append(
                _make_finding(
                    check_id=item["check_id"],
                    title=item["title"],
                    status="not_verified",
                    severity="info",
                    confidence="low",
                    evidence=(
                        "لم تُسترجع استجابة HTTP قابلة للفحص."
                    ),
                    explanation=(
                        "تعذر التحقق من هذه الترويسة؛ "
                        "لا يمكن اعتبارها موجودة أو مفقودة."
                    ),
                    recommendation=item["recommendation"],
                    limitations=[
                        "الفحص غير مكتمل بسبب تعذر الاتصال أو رفض الرابط."
                    ],
                )
            )

    if include_expanded_checks:
        target = validated_target.get("target")
        if target is not None:
            if error is None:
                cors_error = _safe_cors_preflight(target, deadline=deadline, capture=cors_evidence)
                if cors_error is not None:
                    cors_evidence["error"] = cors_error
                if include_active_reflection:
                    reflection_sample = disclosure_capture.get("sample", b"")
                    reflection_complete = disclosure_capture.get(
                        "sample_complete", False
                    )
                    reflection_media = disclosure_capture.get(
                        "media_type", "unknown"
                    )
                try:
                    disclosure_evidence = _collect_disclosure_evidence(
                        target, status_code, disclosure_capture, deadline=deadline
                    )
                except Exception:
                    disclosure_capture.clear()
                    disclosure_collection_error = "internal"
        _collect_redirect_policy(
            target, deadline, http_probe, redirect_dns,
            resolve_destination=True, capture_dns_error=True,
        )
        if error is None:
            expanded_results = evaluate_shared_week3_checks(
                CheckContext(
                    safe_target_url=safe_target_url,
                    connection_error=error,
                    disclosure_collection_error=disclosure_collection_error,
                    deadline=deadline,
                    http_status=status_code,
                    response_headers=headers,
                    tls_metadata=tls_metadata,
                    tls_verified=tls_metadata.get("verified") is True,
                    redirect_dns_answers=redirect_dns.get("addresses", ()),
                redirect_dns_error=redirect_dns.get("error") if redirect_dns.get("error") in ("timeout", "dns_timeout", "dns_capacity", "dns_error") else None,
                    http_probe_status=http_probe.get("status"),
                    http_probe_error=http_probe.get("error"),
                    http_probe_location=http_probe.get("location"),
                    http_probe_request_url=http_probe.get("request_url"),
                    redirect_destination_url=http_probe.get("destination"),
                    cookie_evidence_available=cookie_evidence.get("available"),
                    cookie_observations=cookie_evidence.get("observations", ()),
                    cors_probe_status=cors_evidence.get("status"),
                    cors_probe_error=cors_evidence.get("error"),
                    cors_probe_available=cors_evidence.get("available"),
                    cors_headers=cors_evidence.get("headers", {}),
                    redirect_location_values=access_evidence.get("location_values", ()),
                    redirect_evidence_available=access_evidence.get("available"),
                    redirect_request_url=target_url if access_evidence.get("available") else None,
                    disclosure_evidence=disclosure_evidence,
                )
            )
        else:
            expanded_results = evaluate_week3_evidence(
                EvidenceCollection(
                    http_status=None,
                    connection_error=error,
                    disclosure_collection_error=disclosure_collection_error,
                    tls_metadata=tls_metadata,
                    tls_verified=tls_metadata.get("verified") is True,
                    redirect_dns_answers=redirect_dns.get("addresses", ()),
                redirect_dns_error=redirect_dns.get("error") if redirect_dns.get("error") in ("timeout", "dns_timeout", "dns_capacity", "dns_error") else None,
                    http_probe_status=http_probe.get("status"),
                    http_probe_error=http_probe.get("error"),
                    http_probe_location=http_probe.get("location"),
                    http_probe_request_url=http_probe.get("request_url"),
                    redirect_destination_url=http_probe.get("destination"),
                    cookie_evidence_available=cookie_evidence.get("available"),
                    cookie_observations=cookie_evidence.get("observations", ()),
                    cors_probe_status=cors_evidence.get("status"),
                    cors_probe_error=cors_evidence.get("error"),
                    cors_probe_available=cors_evidence.get("available"),
                    cors_headers=cors_evidence.get("headers", {}),
                    redirect_location_values=access_evidence.get("location_values", ()),
                    redirect_evidence_available=access_evidence.get("available"),
                    redirect_request_url=target_url if access_evidence.get("available") else None,
                    disclosure_evidence=disclosure_evidence)
            )

        # Cache reuses the original response; no collection or network operation.
        expanded_results = tuple(expanded_results) + evaluate_cache_evidence(
            EvidenceCollection(
                connection_error=error,
                http_status=status_code if error is None else None,
                _headers=headers if error is None else {},
                cookie_evidence_available=cookie_evidence.get("available") if error is None else None,
                cookie_observations=cookie_evidence.get("observations", ()) if error is None else (),
            )
        )

        expanded_results += evaluate_passive_evidence(EvidenceCollection(
            http_status=status_code if error is None else None,
            _headers=headers if error is None else {},
            disclosure_evidence=disclosure_evidence if error is None else None,
            connection_error=error,
            disclosure_collection_error=disclosure_collection_error,
        ))

        # Active reflection is strictly opt-in. Never run in a default scan.
        if (
            include_active_reflection
            and authorization_confirmed is True
            and error is None
            and status_code == 200
            and reflection_media == "text/html"
            and reflection_complete is True
            and isinstance(reflection_sample, bytes)
            and 0 < len(reflection_sample) <= 20480
            and (deadline is None or time.monotonic() < deadline)
        ):
            try:
                from .checks.reflection_workflow import (
                    assess_reflection_candidate,
                )
                from .checks.reflection_reporting import (
                    merge_reflection_finding,
                )

                def reflection_sender(probe_url, **capture_options):
                    return _safe_get_response(
                        probe_url,
                        deadline=deadline,
                        **capture_options,
                    )

                observation = assess_reflection_candidate(
                    reflection_sample,
                    base_url=target_url,
                    approved_origin=safe_target_url,
                    authorization_confirmed=True,
                    status=status_code,
                    media_type=reflection_media,
                    complete=reflection_complete,
                    sender=reflection_sender,
                )

                expanded_results = tuple(
                    merge_reflection_finding(item, observation)
                    if item.check_id == "xss_passive_indicators"
                    else item
                    for item in expanded_results
                )

                proofgraph_investigation = (
                    _build_optional_proofgraph(observation)
                )
            except Exception:
                # A failed optional probe cannot become a vulnerability.
                pass

        reflection_sample = b""

        # SPF uses only the hostname captured after target validation.
        spf_domain = (
            target[1]
            if isinstance(target, (tuple, list)) and len(target) >= 2
            else None
        )

        try:
            spf_result = evaluate_spf_domain(
                spf_domain,
                deadline=deadline,
            )
        except Exception:
            # A failure in one check must not abort the complete report.
            spf_result = CheckResult(
                check_id="dns_spf",
                title="\u0633\u064a\u0627\u0633\u0629 SPF \u0644\u0646\u0637\u0627\u0642 \u0627\u0644\u0628\u0631\u064a\u062f \u0627\u0644\u0625\u0644\u0643\u062a\u0631\u0648\u0646\u064a",
                status="error",
                severity="info",
                confidence="low",
                evidence="\u062a\u0639\u0630\u0631 \u0625\u0643\u0645\u0627\u0644 \u062a\u0642\u064a\u064a\u0645 \u0633\u062c\u0644 SPF.",
                explanation="\u062d\u062f\u062b \u062e\u0637\u0623 \u0623\u062b\u0646\u0627\u0621 \u062c\u0645\u0639 \u0623\u0648 \u062a\u062d\u0644\u064a\u0644 \u062f\u0644\u064a\u0644 SPF\u061b \u0644\u0645 \u064a\u062a\u0645 \u0627\u0633\u062a\u0646\u062a\u0627\u062c \u0646\u062a\u064a\u062c\u0629 \u0623\u0645\u0646\u064a\u0629.",
                recommendation="\u0631\u0627\u062c\u0639\u064a \u062e\u062f\u0645\u0629 DNS \u0648\u0627\u0644\u062a\u0646\u0641\u064a\u0630 \u0627\u0644\u062f\u0627\u062e\u0644\u064a \u062b\u0645 \u0623\u0639\u064a\u062f\u064a \u0627\u0644\u0641\u062d\u0635.",
                limitations=("\u0644\u0645 \u064a\u062a\u0645 \u0639\u0631\u0636 \u0642\u064a\u0645 DNS \u0627\u0644\u062e\u0627\u0645 \u0623\u0648 \u062a\u0641\u0627\u0635\u064a\u0644 \u0627\u0644\u0627\u0633\u062a\u062b\u0646\u0627\u0621.",),
            )

        expanded_results = tuple(expanded_results) + (spf_result,)
        try:
            dmarc_result = evaluate_dmarc_domain(
                spf_domain,
                deadline=deadline,
            )
        except Exception:
            # A DMARC failure must not affect SPF or other findings.
            dmarc_result = CheckResult(
                check_id="dns_dmarc",
                title="DMARC policy",
                status="error",
                severity="info",
                confidence="low",
                evidence="DMARC evaluation could not be completed.",
                explanation=(
                    "An internal error occurred while collecting or "
                    "evaluating DMARC evidence; no security conclusion "
                    "was inferred."
                ),
                recommendation=(
                    "Review DNS availability and internal error logs, "
                    "then retry the scan."
                ),
                limitations=(
                    "Raw DNS TXT records and exception details are not "
                    "included in the report.",
                ),
            )

        expanded_results = tuple(expanded_results) + (dmarc_result,)

        try:
            dnssec_result = evaluate_dnssec_domain(
                spf_domain,
                deadline=deadline,
            )
        except Exception:
            # DNSSEC failure must not affect other report findings.
            dnssec_result = CheckResult(
                check_id="dnssec",
                title="DNSSEC indicators",
                status="error",
                severity="info",
                confidence="low",
                evidence="DNSSEC evaluation could not be completed.",
                explanation=(
                    "An internal error occurred while collecting or "
                    "evaluating DNSSEC indicators; no security conclusion "
                    "was inferred."
                ),
                recommendation=(
                    "Review DNS availability and internal error logs, "
                    "then retry the scan."
                ),
                limitations=(
                    "Raw DNS records, key material, and exception details "
                    "are not included in the report.",
                ),
            )

        expanded_results = tuple(expanded_results) + (dnssec_result,)

        try:
            # DNS-only metadata never becomes a validated HTTP target, and is
            # intentionally NOT passed to SPF, DMARC, DNSSEC or HTTP probes.
            takeover_result = evaluate_takeover_domain(
                validated_target.get("takeover_hostname"), deadline=deadline,
            )
        except Exception:
            takeover_result = CheckResult(
                check_id="subdomain_takeover_indicators",
                title="Passive subdomain takeover indicators",
                status="error", severity="info", confidence="low",
                evidence="Passive DNS indicator evaluation could not be completed.",
                explanation="An internal error occurred; no takeover conclusion was inferred.",
                recommendation="Review the internal implementation and retry.",
                limitations=("Raw DNS records and resolver exception details are omitted.",),
            )
        expanded_results = tuple(expanded_results) + (takeover_result,)

        findings.extend(
            result.to_dict() for result in expanded_results
        )

    if selected_checks is not None:
        if error is None and selected_checks & (_PASSIVE_DISCLOSURE_CHECK_IDS | SUPPLEMENTAL_DISCLOSURE_IDS):
            try:
                disclosure_evidence = _collect_disclosure_evidence(
                    validated_target.get("target"), status_code, disclosure_capture,
                    deadline=deadline,
                    include_supplemental=bool(selected_checks & SUPPLEMENTAL_DISCLOSURE_IDS),
                    selected_groups=frozenset(selected_checks & SUPPLEMENTAL_DISCLOSURE_IDS),
                )
            except Exception:
                disclosure_capture.clear()
                disclosure_collection_error = "internal"
        if selected_redirect:
            _collect_redirect_policy(
                selected_target, deadline, http_probe, redirect_dns,
                resolve_destination="redirect_destination_safety" in selected_redirect,
                capture_dns_error=True,
            )
        if selected_target is not None and "cors_misconfiguration" in selected_independent_https:
            cors_error = _safe_cors_preflight(selected_target, deadline=deadline, capture=cors_evidence)
            if cors_error is not None:
                cors_evidence["error"] = cors_error
        if selected_target is not None and "public_security_files" in selected_independent_https:
            public_accounting = {}
            public_results = _collect_public_security_files(
                selected_target, deadline=deadline, accounting=public_accounting,
            )
            existing_disclosure = disclosure_evidence or DisclosureEvidence()
            disclosure_evidence = replace(
                existing_disclosure,
                public_file_results=public_results,
                request_count=existing_disclosure.request_count + public_accounting["request_count"],
            )
        response_results = evaluate_selected_response_policy(
            EvidenceCollection(
                http_status=status_code if error is None else None,
                _headers=headers if error is None else {},
                connection_error=error,
                disclosure_collection_error=disclosure_collection_error,
                tls_metadata=tls_metadata, tls_verified=tls_metadata.get("verified") is True,
                cookie_evidence_available=cookie_evidence.get("available"),
                cookie_observations=cookie_evidence.get("observations", ()),
                disclosure_evidence=disclosure_evidence,
                redirect_location_values=access_evidence.get("location_values", ()),
                redirect_evidence_available=access_evidence.get("available"),
                redirect_request_url=target_url if access_evidence.get("available") else None,
                redirect_dns_answers=redirect_dns.get("addresses", ()),
                redirect_dns_error=redirect_dns.get("error") if redirect_dns.get("error") in ("timeout", "dns_timeout", "dns_capacity", "dns_error") else None,
                http_probe_status=http_probe.get("status"), http_probe_error=http_probe.get("error"),
                http_probe_location=http_probe.get("location"), http_probe_request_url=http_probe.get("request_url"),
                redirect_destination_url=http_probe.get("destination"),
                cors_probe_status=cors_evidence.get("status"), cors_probe_error=cors_evidence.get("error"),
                cors_probe_available=cors_evidence.get("available"), cors_headers=cors_evidence.get("headers", {}),
            ),
            selected_checks,
        )
        findings.extend(result.to_dict() for result in response_results)
        findings.extend(_selected_dns_policy_findings(
            selected_dns, selected_target, selected_target_error, deadline, takeover_hostname=selected_dns_diagnostics.get("takeover_hostname")))
        if any(finding["check_id"] not in _SELECTABLE_CHECK_IDS for finding in findings):
            raise ValueError("Unregistered findings cannot be reported")
        selected_findings = [finding for finding in findings if finding["check_id"] in selected_checks]
        by_id = {finding["check_id"]: finding for finding in selected_findings}
        if len(by_id) != len(selected_findings):
            raise ValueError("Duplicate selected findings cannot be reported")
        findings = [by_id[definition.check_id] for definition in CHECK_DEFINITIONS if definition.check_id in by_id]

    finding_ids = [finding["check_id"] for finding in findings]
    if len(finding_ids) != len(set(finding_ids)):
        raise ValueError("Duplicate findings cannot be reported")
    if set(finding_ids) - _SELECTABLE_CHECK_IDS:
        raise ValueError("Unregistered findings cannot be reported")

    return {
        "scan_id": scan_id,
        "status": "completed",
        "target_url": safe_target_url,
        "scanned_at": scanned_at,
        "engine_version": ENGINE_VERSION,
        "http_status": status_code,
        "summary": _summarize(findings),
        "findings": findings,
        "limitations": REPORT_LIMITATIONS,
        **({"assessment_v1": build_assessment(
            findings, headers=headers, http_status=status_code, response_error=error,
            probe_error=http_probe.get("error"), dns_error=redirect_dns.get("error"),
            cors_error=cors_evidence.get("error"), redirect_status=http_probe.get("status"),
            redirect_location_present=bool(http_probe.get("location")),
            public_file_results=disclosure_evidence.public_file_results if disclosure_evidence else (),
            verified_tls_observation=tls_metadata.get("verified") is True,
            cors_probe_observed=cors_evidence.get("status") is not None,
            **({
                "check_ids": tuple(selected_checks),
            } if selected_checks is not None else {}),
        )} if include_assessment_v1 else {}),
        "notice": REPORT_NOTICE,
        **(
            {
                "proofgraph_investigation":
                    proofgraph_investigation
            }
            if (
                include_active_reflection
                and proofgraph_investigation is not None
            )
            else {}
        ),
        **({"correlations": safe_correlate_findings(findings),
            "correlation_rules_version": CORRELATION_RULES_VERSION} if include_expanded_checks else {}),
    }
