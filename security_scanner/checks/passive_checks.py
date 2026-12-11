"""Passive observations only. No payloads, requests, or exploitability claims."""

from .evaluator import CheckEvaluator
from .result import CheckResult


class PassiveIndicatorEvaluator(CheckEvaluator):
    def _evaluate(self, evidence):
        if evidence.disclosure_collection_error is not None:
            return CheckResult(
                check_id=self.definition.check_id,
                title=self.definition.title,
                status="error", severity="info", confidence="low",
                evidence="Required passive evidence collection failed.",
                explanation="No security conclusion was established.",
                recommendation="Review the collector and repeat the check.",
                limitations=("Internal exception details are omitted.",),
                finding_type="operational_error",
                verification="inconclusive",
            )
        sql = self.definition.check_id == "sqli_passive_indicators"
        observed = False
        sql_sample_valid = False
        if sql:
            disclosure = evidence.disclosure_evidence
            sql_sample_valid = (
                evidence.http_status is not None
                and disclosure is not None
                and disclosure.error_status == evidence.http_status
                and disclosure.error_sample_complete is True
            )
            observed = sql_sample_valid and "sql_error" in disclosure.error_patterns
            if observed:
                description = "A database-error signature category was observed in the original error response."
                explanation = "A database error may disclose implementation details; it does not prove SQL injection."
            elif sql_sample_valid:
                description = (
                    "No recognized SQL error signature was observed in the complete original "
                    "error-response sample."
                )
                explanation = (
                    "No recognized SQL error signature was observed in this bounded sample; "
                    "this does not prove SQL injection is absent."
                )
            else:
                description = "No sufficient database-error evidence was available."
                explanation = (
                    "A database error may disclose implementation details; "
                    "it does not prove SQL injection."
                )
            recommendation = "Use generic public error pages, review server logs privately, and use parameterized queries."
        else:
            csp = evidence.values_for_header("content-security-policy")
            disclosure = evidence.disclosure_evidence
            html = disclosure.passive_xss if disclosure is not None else None
            observed = (html is not None and html.response_status == evidence.http_status
                        and html.state == "direct_url_html_sink")
            description = (
                "A CSP configuration was observed; its protection and application behavior remain unverified."
                if evidence.http_status is not None and csp else
                "No sufficient passive evidence establishes XSS; missing CSP alone is not an XSS finding."
            )
            explanation = "Headers alone cannot establish script injection or prove that XSS is impossible."
            recommendation = "Review context-aware output encoding and CSP with an authorized application assessment."
            if observed:
                description = "A direct URL-fragment/query source to an innerHTML assignment was observed in an inline script."
                explanation = (
                    "This static code-review indicator may need safer text rendering. "
                    "Execution, reachability, identifier binding, URL decoding and exploitability were not established."
                )
                recommendation = "Review the assignment; prefer textContent for text and vetted sanitization for intended HTML."
        sql_status = (
            "warning" if observed else
            "passed" if sql_sample_valid else
            "not_verified"
        ) if sql else ("warning" if observed else "not_verified")
        return CheckResult(
            check_id=self.definition.check_id, title=self.definition.title,
            status=sql_status,
            severity="low" if observed else "info", confidence="low",
            evidence=description, explanation=explanation, recommendation=recommendation,
            limitations=(
                "Passive indicators only; no confirmed exploitable vulnerability or absence of vulnerability.",
                "No payloads, JavaScript execution, forms, crawling, parameter changes or extra requests.",
                "Only existing bounded observations are used; raw content and matched values are omitted.",
                "Only complete original samples are classified; unsupported syntax or missing data remains inconclusive.",
                ("No recognized signature in the bounded sample does not establish absence of SQL injection; "
                 "error signatures have limited coverage and can be imitated; no database interaction or injection was tested."
                 if sql else
                 "Static patterns can occur in unreachable code or with shadowed identifiers; no general data-flow analysis."),
            ),
        )
