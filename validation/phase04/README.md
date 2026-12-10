# Phase 04 development evidence replay

This harness executes authored synthetic evidence with standard-library HTTP
header parsing, then invokes the application's real report and assessment code
at the response-collection boundary. The source-map controls exercise the
collector's structural recognition primitive separately. Names resolve nowhere.
The replay refuses sockets and subprocesses after pin verification. Run it in
a loopback-only process as an additional isolation layer. It does not evaluate
network collection, browser enforcement, remote systems, or blind labels.

Pin the exact candidate plus harness and fixture bytes with `python -B
validation/phase04/replay.py --pin /absolute/path/pin.json`. Store the printed
digest separately. Then execute with `--pin /absolute/path/pin.json --pin-sha256
DIGEST --output /absolute/path/fresh-run`. Set PYTHONPATH to the candidate root
and its already available dependencies. The fixtures and manually specified
expected observations are separate files. The oracle is independent of the
implementation code and is visible to the development operator.

Metrics use one unit per distinct synthetic fixture, with unstable three-round
predictions treated as abstentions. Security metrics use only cases whose
manually assigned ground truth is a decisive security category. Reported
nondecisive state and source-map recognition comparisons remain visible per
check, separately from security confusion counts. Unsupported classes have
undefined precision or recall when the denominator is zero. No confirmed
vulnerability or holdout case is included in this replay.
