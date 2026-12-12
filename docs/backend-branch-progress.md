# CyberShield — Backend Branch Progress

**Owner:** Bilsan — Flask API / Backend  
**Branch:** `bilsan/week4-dns-api-contract`  
**Scope:** Backend-owned API validation, resource controls, scanner adapter boundary, API contract, and Backend tests.

## Verified branch baseline

- Baseline commit: `7d1ad3812b9e7fef441c6e9a0a5e7b05c544b8d7`
- Current Backend branch head at this note: `284dd2f77fe292497b26d1b6861404523eb6006c`
- Branch comparison: 19 commits ahead, 0 behind the baseline.
- GitHub Actions run [#98](https://github.com/dalalcoderwitch/CyberShield/actions/runs/48993068892): **success**, **1071 passed in 5.31s**, testing commit `5a28e4ece08b9961d0f9566207f3bf33744b6fe3`.
- GitHub Actions run [#99](https://github.com/dalalcoderwitch/CyberShield/actions/runs/48993217574): **success**, **1072 passed in 5.32s**, testing commit `ccf90cef8686e91de18574a6f5e098ee3986bef8`.
- GitHub Actions run [#100](https://github.com/dalalcoderwitch/CyberShield/actions/runs/48993309199): **success**, **1072 passed in 5.50s**, testing commit `77b7f9d51d69537edf9319603a09d9ba6e729db0`.
- GitHub Actions run [#101](https://github.com/dalalcoderwitch/CyberShield/actions/runs/48993591970): **success**, testing the documentation update at commit `284dd2f77fe292497b26d1b6861404523eb6006c`.
- GitHub Actions run [#102](https://github.com/dalalcoderwitch/CyberShield/actions/runs/48993605366): **success**, **1072 passed in 6.23s**, testing current branch head `0f28c50247f8e7e43aef3935bec7c574d011d551`.

## Latest verified state

The latest commit records the verified branch state. CI #102 completed successfully on that exact commit with 1072 tests passing in 6.23s. The run log contains a Node.js `url.parse()` deprecation warning from workflow tooling; it did not fail the Python test job.

## Backend work covered on this branch

- Flask request validation, including JSON shape, URL length, authorization type, and the 16 KiB request-body boundary.
- Scan concurrency capacity, per-source rate limiting, scan deadline handling, safe error responses, and capacity release after failure.
- Rate-limit regression coverage for the per-source request ceiling, rejection before DNS/scanner work, source isolation, expiry after the configured window, bounded source tracking, and reclaiming expired source entries.
- Preflight validation of optional scanner request capabilities before DNS resolution.
- Adapter forwarding for supported options, with explicit `501 SCANNER_OPTION_UNAVAILABLE` behavior when the installed scanner engine lacks a requested capability.
- API contract documentation for `include_assessment_v1` and selective `check_ids` requests.
- Flask API integration tests preserving report findings, summaries, partial failures, and correlation metadata.
- Controlled local integration coverage for DNS-to-pinned-socket behavior, TLS SNI and hostname verification, bounded response sampling, and response cleanup.

## Ownership boundaries and outstanding integration

- No files under `security_scanner/` were changed by this Backend work. Scanner engine implementation, registry behavior, and security-rule validation remain with Dalal.
- No files under `mobile/` were changed. Flutter parsing, presentation, and mobile-side request changes remain with Ahmad.
- The currently installed scanner engine on this branch does not expose `include_assessment_v1` and selective `check_ids` support. The Backend rejects those unavailable options with `501`; this is intentional fail-closed behavior, not proof that those scanner features are live.
- Public recursive DNS, broad external IPv4/IPv6 paths, multi-process rate limiting, reverse-proxy limits, and production deployment behavior are not established by the controlled automated tests.
- The rate limiter is process-local and keys clients by the source address Flask sees directly. A multi-worker or reverse-proxy deployment needs deployment-level shared rate limiting and trusted proxy configuration; that production integration is not claimed here.

## Scope decision

This note records Backend progress only. It does not close Dalal's scanner tasks, Ahmad's Flutter tasks, or the end-to-end cross-client rollout. The pull request remains unmerged; no merge into `main` is claimed.
