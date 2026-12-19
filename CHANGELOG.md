# Changelog

All notable changes to `mcp-lockout` are documented in this file.

## [0.4.0] - 2026-12-19

### Security Audit & Hardening
- **Untrusted `readOnlyHint` bypass fixed (`src/policy/evaluator.ts`):** Explicit mutating keywords (`delete`, `drop`, `write`, `exec`, etc.) now run before untrusted server `readOnlyHint: true` annotations (operator policy `readOnlyTools` still overrides keywords).
- **Fail-closed lock & plan stores (`src/security/pinning.ts`, `src/policy/plan-gate.ts`):** Corrupt or malformed `tools.lock.json` and `plans.json` now throw explicit errors instead of resetting to empty `{}`. Enforced minimum 6-hex-char prefixes across `findByPrefix`/`approve`/`reject`/`tryConsumeApproval` and added `PlanStore.pruneExpired()`.
- **Unicode & Spanish tool-poisoning defense (`src/security/pinning.ts`):** Strips zero-width/invisible/soft-hyphen chars before regex scanning, blocks bidi-override controls outright, catches `<system>`/`[INST]`/`<<SYS>>` delimiter tags, and detects Spanish injection/concealment phrases.
- **SQL preflight & live SQLite hardening (`src/simulators/preflight.ts`, `src/simulators/sqlite-live.ts`):** Fixed `isWritableCte` downgrading `CRITICAL` stacked batches back to `HIGH` via `maxRisk()`; added Postgres dollar-quoting (`$$...$$`, `$tag$...$tag$`) and backslash-escape support; expanded `MUTATING_SQL_HEAD` (`DO`, `COPY`, `ATTACH`, `DETACH`, `VACUUM`, `REINDEX`, `LOAD`, `IMPORT`, `SET`) and mutating `PRAGMA key = val`; stripped trailing `RETURNING`/`ORDER BY`/`LIMIT`/`OFFSET` from `countPreviewSql`; expanded `fs-diff` aliases, `file://` decoding, and 2 MB/binary guards; blocked `load_extension`/`ATTACH`/`DETACH`/`PRAGMA`/`VACUUM` before live SQLite execution; restricted dynamic `db_path` fallback to existing workspace `.db`/`.sqlite`/`.sqlite3` files; escalated `CTE_DELETE`/`CTE_UPDATE >= 50%` to `CRITICAL`.
- **Streamable HTTP & proxy hardening (`src/proxy/upstream.ts`, `src/proxy/stdio-proxy.ts`):** Enforced `https://` for non-loopback hosts unless `--allow-insecure-http` is explicitly set; added per-request `AbortController` timeouts, `Mcp-Protocol-Version` header, streaming `maxResponseBytes` cap (5 MB), and `SIGKILL` escalation on stubborn stdio children; invalidated `catalogLoaded` on `notifications/tools/list_changed`; blocked `_meta` spoofing of `clientLabel`/`protocolVersion` after `initialize` and let stateless `elicitation: false` reset support; wrapped all `callUpstreamInternal` calls in `try/catch` with timeout; passed full `planHash` and checked `approveRes.ok` in elicitation; cleared elicitation timers on client disconnect; fixed multi-byte UTF-8 truncation (`truncateUtf8`).
- **Concurrency & HMAC audit upgrades (`src/utils/file-lock.ts`, `src/audit/hmac-log.ts`, `src/security/redactor.ts`):** Verified unique lock ownership tokens before unlink and `fsyncSync` in `writeFileAtomic`; switched `verifyAuditLog` to `crypto.timingSafeEqual`, added `O(1)` EOF tail reading for `record()`, and exposed `keySource` (`env` vs `local-file`); added redaction for `ASIA`, `AIza`, Stripe `sk_live_`/`rk_live_`, `glpat-`, `npm_`, JWTs, `session_token`, `pwd`, and inline DB URL credentials (`postgres://user:[REDACTED]@host`).

### Operator UX, Sync & Tooling
- **`mcp-lockout doctor [--json]`:** Checks Node.js/`node:sqlite`, policy YAML validity, HMAC key source, audit chain integrity, `tools.lock.json`/`plans.json` health, and unprotected MCP coverage across detected agents.
- **Sync & CLI fixes (`src/agents/sync.ts`, `src/cli.ts`):** Added Windsurf (`~/.codeium/windsurf/mcp_config.json`), remote `url` discovery, fixed `buildStarterYaml` for wrapped `--url` servers, switched config writes to `writeFileAtomic`, reported invalid JSON configs instead of silently skipping, preserved/warned on remote `headers`, added global `--config` before subcommand, `--allow-insecure-http` on `wrap`, and policy-missing warning on `sync --apply`.
- **HTML Dossier & Watch TUI (`src/audit/html-report.ts`, `src/cli/watch.ts`):** Fixed mobile `390x844` first-viewport fit (compact 3-column KPI grid & responsive `.plan-row`), added Pinned Tool Schemas table, HMAC key source badge, truncation notice, ARIA tab roles/keyboard nav, `@media print` stylesheet, watch feedback toasts, SQL/content previews, and `SIGINT`/`SIGTERM` raw-mode cleanup.
- **Release, Dependencies & CI (`package.json`, `.github/workflows/`):** Upgraded `zod` to `^4.6.7` (patching high-severity `GHSA-mrhx-c7xc-m3w5`), added `"exports"` map, fixed `release.yml` so empty `NODE_AUTH_TOKEN` does not override OIDC Trusted Publishing, added `pnpm audit --prod --audit-level=high` to CI, and expanded the test suite to **66 automated tests across 7 suites**.

## [0.3.0] - 2026-12-16

### Major Features
- **Native MCP Elicitation (`elicitation/create`) & MCP `2026-07-28` Support:** Detects client elicitation capability (Claude Code, OpenCode, Antigravity, Codex, VS Code) and prompts the operator in-client with preflight risk, diff/row-count impact, and `plan_hash` for 1-click single-use release — falling back fail-closed to 2-phase `watch`/`approve` on clients without elicitation. Also supports `2026-07-28` `server/discover` and per-request `_meta` capabilities.
- **Streamable HTTP Remote MCP Proxy (`mcp-lockout wrap --url <https://...>`):** Decoupled `UpstreamBridge` (`src/proxy/upstream.ts`) bridges local `stdio` clients to remote Streamable HTTP MCP servers with JSON + SSE (`text/event-stream`) parsing, `Mcp-Session-Id` propagation, `2026-07-28` `Mcp-Method`/`Mcp-Name` headers, and environment-sourced Bearer auth (`--auth-env`). Added opt-in `--include-remote` to `mcp-lockout sync` and clean URL restoration in `unwrap`.
- **Live Transactional SQLite `BEGIN ... ROLLBACK` Simulator (`src/simulators/sqlite-live.ts`):** Uses Node 22 built-in `node:sqlite` (zero dependencies, graceful Node 20 fallback) to run single DML statements inside an immediately rolled-back transaction and report exact affected row counts and table percentage with zero committed changes.
- **Enterprise Showcase & Visual Dossier:** Upgraded `mcp-lockout demo` with a live 120-row SQLite `invoices` database (`48 of 120 rows (40%)`), added [`docs/audit-dossier.png`](./docs/audit-dossier.png) preview in `README.md`, and added [`examples/powerbi-and-ops.yaml`](./examples/powerbi-and-ops.yaml) unifying `powerbi-orchestrator-mcp`, SQL, filesystem, and remote GitHub MCP.
- **Tests:** Expanded test suite to **47 automated tests** across 6 suites (`tests/v03.test.ts` adds live SQLite rollback, Elicitation accept/decline/fallback, Streamable HTTP JSON+SSE proxy, and remote sync/unwrap coverage).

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
