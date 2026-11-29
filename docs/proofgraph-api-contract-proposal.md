# CyberShield ProofGraph API Contract Proposal

Status: PROPOSED - requires Backend and Flutter review.
Version: 1.0

## Ownership

- Scanner: constructs the investigation.
- Backend: reviews and forwards the optional field.
- Flutter: displays evidence without changing its meaning.

This is a proposal, not an approved API contract.

## Activation

The Scanner may return the optional top-level field:

`proofgraph_investigation`

Only when:
- `include_expanded_checks` is true.
- `include_active_reflection` is true.
- `authorization_confirmed` is true.
- A usable reflection observation was collected.

The field is omitted when no usable investigation exists.

Field absence does not mean that the target is safe.

The default scan does not activate reflection probing.

## Invariants

1. Existing finding IDs and the 30-finding expanded report
   are not changed by ProofGraph.
2. The investigation does not independently verify XSS
   exploitability.
3. `vulnerability_confirmed` must remain false in v1.
4. `xss_verification` must remain `not_verified` in v1.
5. The evidence graph contains nodes and directed links.
6. Evidence plan actions are informational human reviews.
7. The report contains no raw probe marker or HTML body.
8. A report ID is derived from sanitized report content.
   It is not a scan ID, a digital signature, or proof of
   source authenticity.
9. Identical sanitized observations can produce the same
   report ID, even across different targets or scans.
10. Input candidate provenance is inferred from the
    workflow result, not independently authenticated.

## Field placement

Top-level optional field:
`proofgraph_investigation`

Nested sections:
- `proof_graph`: evidence nodes, links and limitations.
- `evidence_plan`: missing evidence and suggested actions.
- `next_action`: first recommended manual review.
- `outcome`: observed, not observed or inconclusive
  assessment as represented by the builder.
- `report_id`: deterministic sanitized content fingerprint.

This v1 payload does not contain target identity,
source hashes, timestamps, or ProofGraph v2 encoding
evidence. Those capabilities require a separate contract.

## Compatibility

Backend must not recalculate vulnerability classifications.
Flutter must not present reflection as confirmed XSS.

The Flask forwarding behavior and Flutter presentation
have not yet been validated end-to-end.

## Example

Generated from the current Scanner implementation using
a synthetic reflection observation; no network request.

```json
{
  "schema_version": "1.0",
  "report_type": "xss_evidence_investigation",
  "check_id": "xss_passive_indicators",
  "outcome": "reflection_observed",
  "summary": "Harmless input reflection observed. XSS exploitability is not verified.",
  "xss_verification": "not_verified",
  "vulnerability_confirmed": false,
  "proof_graph": {
    "schema_version": "1.0",
    "check_id": "xss_passive_indicators",
    "outcome": "reflection_observed",
    "xss_verification": "not_verified",
    "nodes": [
      {
        "id": "input_discovery",
        "label": "Input discovery",
        "state": "observed",
        "explanation": "A permitted GET candidate was selected.",
        "contexts": []
      },
      {
        "id": "reflection_probe",
        "label": "Reflection probe",
        "state": "observed",
        "explanation": "A harmless unique marker was observed in the analyzed HTTP response.",
        "contexts": []
      },
      {
        "id": "context_classification",
        "label": "Reflection context",
        "state": "observed",
        "explanation": "The reflected marker context was classified.",
        "contexts": [
          "script_code"
        ]
      },
      {
        "id": "encoding_review",
        "label": "Output encoding",
        "state": "not_verified",
        "explanation": "Context-appropriate output encoding was not established by this observation.",
        "contexts": []
      },
      {
        "id": "execution_verification",
        "label": "XSS exploitability",
        "state": "not_verified",
        "explanation": "Script execution and XSS exploitability were not established.",
        "contexts": []
      }
    ],
    "links": [
      {
        "source": "input_discovery",
        "target": "reflection_probe",
        "relationship": "precedes"
      },
      {
        "source": "reflection_probe",
        "target": "context_classification",
        "relationship": "provides_context"
      },
      {
        "source": "context_classification",
        "target": "encoding_review",
        "relationship": "requires_review"
      },
      {
        "source": "encoding_review",
        "target": "execution_verification",
        "relationship": "insufficient_for_confirmation"
      }
    ],
    "limitations": [
      "Reflection is not proof of XSS.",
      "Output encoding was not verified by this graph.",
      "JavaScript execution was not tested.",
      "No raw marker, payload, or response body is retained."
    ]
  },
  "evidence_plan": {
    "schema_version": "1.0",
    "check_id": "xss_passive_indicators",
    "outcome": "reflection_observed",
    "resolved_nodes": 3,
    "total_nodes": 5,
    "missing_evidence": [
      "encoding_review",
      "execution_verification"
    ],
    "next_actions": [
      {
        "action_id": "review_output_encoding",
        "title": "Review JavaScript string escaping",
        "rationale": "Reflection occurs inside a script. A marker alone cannot establish safe or unsafe JavaScript encoding.",
        "evidence_node": "encoding_review",
        "mode": "human_review",
        "automatic_network_requests": 0,
        "automatically_executable": false
      },
      {
        "action_id": "review_exploitability_evidence",
        "title": "Review whether exploitability is established",
        "rationale": "Do not confirm XSS without independent, authorized evidence of exploitability.",
        "evidence_node": "execution_verification",
        "mode": "human_review",
        "automatic_network_requests": 0,
        "automatically_executable": false
      }
    ],
    "xss_verification": "not_verified",
    "vulnerability_confirmed": false,
    "limitations": [
      "Resolved node count is not a security score.",
      "Recommendations require authorized human review.",
      "No requests or exploit attempts are performed."
    ]
  },
  "next_action": {
    "action_id": "review_output_encoding",
    "title": "Review JavaScript string escaping",
    "rationale": "Reflection occurs inside a script. A marker alone cannot establish safe or unsafe JavaScript encoding.",
    "evidence_node": "encoding_review",
    "mode": "human_review",
    "automatic_network_requests": 0,
    "automatically_executable": false
  },
  "limitations": [
    "This is an evidence report, not proof of exploitation.",
    "The evidence count is not a security score.",
    "The report builder makes no network requests.",
    "The content ID is not an authenticated signature."
  ],
  "report_id": "PG-ef1db2c761e23500ae3f"
}
```
