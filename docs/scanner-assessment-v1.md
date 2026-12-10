# Scanner assessment v1 integration

Scanner callers can pass the keyword-only argument `include_assessment_v1=True` to
`security_scanner.report.scan_target`. It changes neither transport behavior nor
the existing findings and aggregate summary. The Flask route and Flutter app
require owner review before exposing this option to API clients.

The additional `assessment_v1` object has schema version 1 and policy version
`cybershield-observation-v1`. Its `results` contains one row per registered ID.
An omitted check receives `not_run`, including expanded checks in a foundational
scan. Clients should render results from this field when negotiating the version
and use the existing report for clients that have not opted in.

- Render security verdict, execution state, and vulnerability verification
  as separate fields. A null verdict has no security severity or confidence.
- The verdict summary counts completed decisions. State counts partition the
  registered checks. Potential and confirmed partition the vulnerability count.
- An authenticated, typed TLS certificate verification failure can support a
  certificate-verification policy finding. Expiry, identity subtype and chain
  cause remain unclassified unless separately observed.
- CSP pass covers supported enforcement directive presence only. Permissions
  Policy pass covers an explicit empty geolocation allowlist in the captured
  response. Both are CyberShield policies.
- Generic open redirects, arbitrary CORS, source map publication, generic
  disclosure signatures and cacheability warnings require context. A legacy
  sensitive-file marker is capped at POTENTIAL in the authoritative report.
  CONFIRMED is reserved for attributable evidence. No current path confirms a
  vulnerability on the evidence exposed to this assessment layer.

The neutral JSON conformance fixture at
`tests/fixtures/assessment_v1_policy_examples.json` contains independent
expectations for API and mobile review. It contains synthetic evidence, with no
reference observations or holdout labels. Do not retain response values in a
client's assessment row.

Proposed integration for owner review is to validate an optional strict boolean
at the API boundary, forward it through the adapter only when enabled, and
preserve the `assessment_v1` field unmodified in serialization. Flutter should
parse the optional object without disturbing legacy parsing. It should render
inconclusive, not run, and operational failures separately and avoid computing
a verdict from the legacy status if an authoritative row exists.
