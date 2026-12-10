# Phase 05 HSTS development qualification

The scanner checks the normalized response field for valid Strict-Transport-Security
syntax and a positive lifetime. RFC 6797 sections 6.1 and 6.1.1 define the field
and quoted-value syntax. Section 6.1.2 defines the valueless includeSubDomains
directive. The positive lifetime threshold and conservative handling of merged
fields are CyberShield policy. Section 8.1 defines first-field behavior for user
agents given separate wire fields. Requests presents a combined value at this
boundary. The scanner cannot reconstruct or claim first-field browser behavior
from it. [IETF RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html#section-6.1)

The correction applies to the shared header evaluator. An accepted quoted
lifetime changes the legacy HSTS status to passed. An invalid field formerly
accepted solely on the strength of a positive-looking lifetime changes the
legacy status to warning. Report field names, types, and assessment reason
codes are preserved.

The oracle is a manually authored decision table and imports no scanner code.
The development operator has access to the labels. The transport result is
synthetic. The test begins with ordered field values, uses the installed urllib3
header container and Requests mapping, and enters the real report at the
response collection boundary. A case tagged as an operational failure is
excluded from the decisive security confusion matrix. CONFIRMED on a scoped
header verdict describes the evidence for that verdict.

From the candidate root with the installed Python dependencies:

```powershell
python -B -m pytest -p no:cacheprovider -q tests/test_phase05_hsts.py
python -B -m validation.phase04.replay --pin C:/path/outside/candidate/pin.json
python -B -m validation.phase05.replay --pin C:/path/outside/candidate/pin.json --pin-sha256 DIGEST --output C:/path/outside/candidate/new-run
```

The runner denies socket and subprocess audit events after verifying the pin.
Each round is written incrementally. A run interrupted before manifest
publication remains partial evidence. Metrics count one observation per
distinct fixture. These hand-picked controls provide no sampling basis for
population confidence intervals.
