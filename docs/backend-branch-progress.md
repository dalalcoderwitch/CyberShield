# CyberShield — Backend Branch Progress

**Owner:** Bilsan — Flask API / Backend  
**Branch:** `bilsan/week4-dns-api-contract`  
**Scope:** Backend-owned API validation, resource controls, scanner adapter boundary, API contract, and Backend tests.

## Verified branch baseline

- Baseline commit: `7d1ad3812b9e7fef441c6e9a0a5e7b05c544b8d7`
- Backend branch before this note: `0933e81d6bde930735439491332e29501dac64cf`
- GitHub Actions run [#95](https://github.com/dalalcoderwitch/CyberShield/actions/runs/48991790335): **success**
- Test result from the run log: **1069 passed in 5.34s**
- The run tested commit `0933e81d6bde930735439491332e29501dac64cf`. The additional rate-limit regression added with this note requires its own subsequent CI run.

## Backend work covered on this branch

- Flask request validation, including JSON shape, URL length, authorization type, and the 16 KiB request-body boundary.
- Scan concurrency capacity, per-source rate limiting, scan deadline handling, safe error responses, and capacity release after failure.
- Preflight validation of optional scanner request capabilities before DNS resolution.
- Adapter forwarding for supported options, with explicit `501 SCANNER_OPTION_UNAVAILABLE` behavior when the installed scanner engine lacks a requested capability.
- API contract documentation for `include_assessment_v1` and selective `check_ids` requests.
- Flask API integration tests preserving report findings, summaries, partial failures, and correlation metadata.
- Controlled local integration coverage for DNS-to-pinned-socket behavior, TLS SNI and hostname verification, bounded response sampling, and response cleanup.
- A new focused Backend regression asserts that the sixth request from a source is rejected with `429 RATE_LIMIT_EXCEEDED` before another DNS resolution or scanner invocation.

## Ownership boundaries and outstanding integration

- No files under `security_scanner/` were changed by this Backend work. Scanner engine implementation, registry behavior, and security-rule validation remain with Dalal.
- No files under `mobile/` were changed. Flutter parsing, presentation, and mobile-side request changes remain with Ahmad.
- The currently installed scanner engine on this branch does not expose `include_assessment_v1` and selective `check_ids` support. The Backend rejects those unavailable options with `501`; this is intentional fail-closed behavior, not proof that those scanner features are live.
- Public recursive DNS, broad external IPv4/IPv6 paths, multi-process rate limiting, reverse-proxy limits, and production deployment behavior are not established by the controlled automated tests.
- The latest successful CI result above predates the additional rate-limit regression in this note. A new run must pass before this new test is counted as verified.

## Scope decision

This note records Backend progress only. It does not close Dalal's scanner tasks, Ahmad's Flutter tasks, or the end-to-end cross-client rollout. No merge into `main` is claimed.
