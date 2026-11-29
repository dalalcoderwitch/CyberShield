# CyberShield - ProofGraph Team Integration Handoff

Status: PROPOSED - team review required.
Contract version: ProofGraph v1.
Branch: feature/security-findings-v2.

## 1. Current Scanner implementation

The Scanner produces an optional top-level JSON field:

`proofgraph_investigation`

The investigation is included only when a usable
reflection observation is available and the scan
has been explicitly authorized and enabled.

Required activation conditions:

- `include_expanded_checks`: true
- `include_active_reflection`: true
- `authorization_confirmed`: true

Default scans do not activate reflection probing.

The optional investigation must not change the
existing 30 expanded findings.

A missing investigation does not prove safety.

## 2. Backend review - Bailsan

Review the local changes in:

- backend/app.py
- backend/scanner.py

Required behavior:

- Accept `include_active_reflection` as an optional
  strict boolean, defaulting to false.
- Reject active reflection without expanded checks.
- Require explicit authorization.
- Forward the option to the Scanner only when enabled.
- Preserve `proofgraph_investigation` in JSON responses.
- Do not change finding status or severity.
- Preserve existing request, deadline and capacity limits.

Relevant tests:

`tests/test_proofgraph_flask_passthrough_v1.py`

These tests use a mocked Scanner.
They are not proof of live end-to-end integration.

Backend changes require owner review before commit.

## 3. Flutter review - Ahmad

Relevant files:

- mobile/lib/services/scan_api_service.dart
- mobile/lib/models/scan_report.dart
- mobile/lib/screens/report_screen.dart

Required behavior:

- Keep active reflection disabled by default.
- Provide explicit authorized opt-in before requesting it.
- Send `include_active_reflection: true` only when enabled.
- Continue sending `include_expanded_checks: true`.
- Parse the optional `proofgraph_investigation` field.
- Handle absent investigations without an error.
- Show evidence nodes, limitations and manual next actions.
- Never label reflection as confirmed XSS.
- Do not invent missing evidence or classifications.
- Preserve the existing findings display.

Flutter implementation and widget tests
remain pending.

## 4. Security invariants

- `vulnerability_confirmed` is false in v1.
- `xss_verification` is `not_verified` in v1.
- ProofGraph is not proof of XSS exploitability.
- No raw marker or response body belongs in the report.
- Report IDs are content fingerprints, not signatures.
- Manual recommendations do not trigger network requests.

## 5. Scope boundaries

ProofGraph v1 is the current optional Scanner report
integration.

ProofGraph v2 processes separate reflection and encoding
evidence records. It is not yet automatically included
in live Scanner or Flask responses.

A separate API contract is required for v2.

## 6. Acceptance checklist

- Review Backend option validation and forwarding.
- Commit Backend changes only after Bailsan's review.
- Run Flask passthrough and API regression tests.
- Implement optional Flutter parsing and presentation.
- Run Flutter model and widget tests.
- Run an authorized end-to-end integration test.
- Verify expanded finding counts remain unchanged.
- Confirm no XSS vulnerability is falsely reported.
- Merge to main only after team review.

Reference:
docs/proofgraph-api-contract-proposal.md
