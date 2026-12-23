# Architecture

`mcp-lockout` is a lightweight, zero-bloat (`zod` + `yaml` only) Lockout/Tagout (LOTO) proxy that sits transparently between **any MCP client** (Claude Code, OpenCode, Cursor, Windsurf, Antigravity, Codex) and **any `stdio` or Streamable HTTP MCP server**.

## Request & Lockout Lifecycle

```mermaid
flowchart TD
    C["MCP Client (Claude Code / OpenCode / Cursor / Windsurf / Codex / Antigravity)"]
    P["StdioLockoutProxy (JSON-RPC 2.0 + Elicitation)"]
    PIN["SchemaPinStore (tools.lock.json + Unicode/EN/ES Scanner)"]
    SEC["Boundary Guards (Path Containment + Secret Arg Blocker)"]
    POL["Policy Evaluator (allow/deny, keywords > readOnlyHint, --readonly, blastRadius)"]
    GATE["2-Phase PlanStore (SHA-256 plan_hash, fail-closed, single-use, TTL)"]
    SIM["3-Level Preflight Engine (fs-diff -> sql-preview/sqlite-live -> schema-dryrun -> plan-preview)"]
    AUD["HmacAuditLog (Fail-Closed HMAC-SHA256 Chain, O(1) Tail, timingSafeEqual)"]
    UP["UpstreamBridge (stdio subprocess or HTTPS Streamable HTTP)"]
    OP["Human Operator (Elicitation / watch / approve / doctor)"]

    C <--> P
    P --> PIN
    P --> SEC
    SEC --> POL
    POL -- "read / explicit dry_run=true" --> UP
    POL -- "blocked / readonly" --> AUD
    POL -- "mutate (lockout)" --> GATE
    GATE -- "approved exact hash (single-use)" --> AUD --> UP
    GATE -- "no approval yet" --> SIM --> GATE
    SIM --> AUD
    OP -- "inspect & release" --> GATE
```

## Module Map

| Path | Responsibility |
|---|---|
| `src/proxy/stdio-proxy.ts` | Transparent JSON-RPC 2.0 proxy (`tools/*`, `resources/*`, `prompts/*`), paginated `tools/list`, taint tracking, `traceparent`, `inputRequired` (2026-07-28), `structuredContent`/error redaction, MCP Elicitation, and `lockout_health`. |
| `src/proxy/upstream.ts` | `StdioUpstreamBridge` (`SIGTERM`->`SIGKILL` escalation) and `StreamableHttpUpstreamBridge` (HTTPS enforcement, `redirect: "error"`, SSE parsing, 2026-07-28 stateless session omission, `traceparent`, timeouts, 5 MB body cap). |
| `src/policy/schema.ts` | Strict Zod schemas & YAML loader for `mcp-lockout.yaml` (incl. `strictPins`, `taint` rules) plus `MCP_LOCKOUT_READONLY` override. |
| `src/policy/evaluator.ts` | Fail-closed tool classification (token-boundary keywords > untrusted `readOnlyHint`), glob allow/deny lists, and recursive blast-radius array caps. |
| `src/policy/plan-gate.ts` | Fail-closed `.mcp-lockout/plans.json` with SHA-256 canonical hashing, 6-char min prefix, TTL, `pruneExpired()`, preserved `rejected`/`approved` states, single-use consumption, and tamper detection. |
| `src/simulators/preflight.ts` | Multi-hunk LCS `fs-diff` (incl. `edit_file` `old_string`/`new_string`/`edits[]`, `file://`, 2 MB/binary guard), dual-dialect hardened `sql-preview` (`EXPLAIN ANALYZE`, `INTO OUTFILE`, stripped `WHERE`), native `schema-dryrun`, and `plan-preview`. |
| `src/simulators/sqlite-live.ts` | Isolated temp-copy `node:sqlite` `BEGIN IMMEDIATE ... ROLLBACK` simulator (64 MB cap, WAL/SHM copy, blocks `load_extension`/`ATTACH`/`DETACH`/`PRAGMA`/`VACUUM`/`ZEROBLOB`/`WITH RECURSIVE`/`sqlite_master`). |
| `src/security/pinning.ts` | Fail-closed SHA-256 schema pinning (`tools.lock.json`, opt-in `strictPins`) + Unicode Tags/bidi/invisible & EN/ES poisoning scanner across description, `annotations.title`, and `inputSchema`. |
| `src/security/paths.ts` | Symlink-safe workspace root containment, control-plane self-defense (`.mcp-lockout/`, `mcp-lockout.yaml`, `.git/hooks`, `.git/config`), case-insensitive `.env*`, nested array recursion, and `file://` decoding. |
| `src/security/redactor.ts` | Recursive secret parameter rejection and deep token/JWT/cloud-key/`Basic`/DB-URL-password redaction with circular-ref guard. |
| `src/audit/hmac-log.ts` | Fail-closed HMAC-SHA256 chained JSONL audit log with `fsyncSync`, UTF-8-safe streaming verify (`AuditStatusCounts`), chunked backward tail reader, `traceparent`, and `audit checkpoint`. |
| `src/audit/html-report.ts` | Responsive offline HTML governance dossier with strict SHA-256 CSP, accurate total KPIs on truncated logs, `traceparent`, Pinned Tool Schemas table, ARIA tabs, and `@media print`. |
| `src/agents/sync.ts` | Multi-agent discovery (local + remote, incl. Windsurf), atomic writes, backup creation, invalid-JSON reporting, header warnings, and clean unwrap. |
| `src/utils/file-lock.ts` | Advisory `O_CREAT|O_EXCL` lock with unique ownership tokens, self-healing `.reap` stale-lock recovery, and `fsyncSync` atomic temp+rename writes. |
| `src/cli.ts`, `src/cli/watch.ts`, `src/cli/demo.ts` | CLI with strict flag validation (`--flag=value`), read-only `doctor`/`status`, `audit checkpoint`, interactive `watch` TUI, and 1-command `demo`. |
