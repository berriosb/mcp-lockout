# Changelog

All notable changes to `mcp-lockout` are documented in this file.

## [0.2.0] - 2026-12-16

### Security & Reliability Hardening
- **Tool Schema Pinning & Rug-Pull Defense (`src/security/pinning.ts`):** Pins SHA-256 fingerprints of `{name, description, inputSchema, annotations}` in `.mcp-lockout/tools.lock.json`, quarantines drifted tools (`BLOCKED_RUG_PULL`), scans descriptions for prompt-injection poisoning patterns, and adds `mcp-lockout pin <list|reset>`.
- **Hardened SQL Preflight Parser (`src/simulators/preflight.ts`):** Strips `--` and `/* */` comments, splits semicolon batches outside string literals, and catches stacked queries (`SELECT 1; DROP TABLE ...`) and data-modifying CTEs (`WITH ... DELETE/UPDATE/INSERT`).
- **Multi-Agent Concurrency Safety (`src/utils/file-lock.ts`):** Added zero-dependency advisory file locks (with stale-lock recovery) and atomic write-temp-rename to `HmacAuditLog`, `PlanStore`, and `SchemaPinStore`.
- **Expanded Path Containment (`src/security/paths.ts`):** Added `file://` URI decoding, expanded path argument aliases (`filepath`, `filename`, `src`, `dest`, `cwd`, `uri`, `file_uri`), and sensitive path value scanning.
- **Proxy Edge-Case Fixes (`src/proxy/stdio-proxy.ts`):** Added lazy `tools/list` fetching when clients skip discovery, clean pass-through for explicit native `dry_run: true` calls, and graceful `LOCKOUT_AUDIT_FAILURE` JSON-RPC error reporting when fail-closed audit writes fail.

### Operator Experience & Governance
- **`mcp-lockout watch`:** Interactive real-time terminal console to inspect pending lockout plans and approve/reject with a single keypress (`[a]`/`[r]`).
- **`mcp-lockout demo`:** 1-command self-contained showcase demonstrating secret redaction, SQL hazard detection, native `dry_run` forcing, `fs-diff`, anti-tamper blocking, human release, and HMAC verification.
- **`mcp-lockout audit report`:** Self-contained offline HTML governance & HMAC audit dossier with client-side filters and XSS escaping.
- **Documentation & Tests:** Added `SECURITY.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, and expanded the test suite from 9 to **39 tests** across 5 test files.

## [0.1.0] - 2026-12-16

- Initial public release on npm (`mcp-lockout@0.1.0`): transparent `stdio` LOTO proxy, 3-level preflight simulators, 2-phase `plan_hash` approval, workspace/secret guards, HMAC-chained audit log, multi-agent `init`/`sync`/`unwrap`, and GitHub Actions CI.
