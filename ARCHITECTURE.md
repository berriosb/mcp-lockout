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
| `src/proxy/stdio-proxy.ts` | Transparent JSON-RPC 2.0 proxy, `list_changed` invalidation, `_meta` anti-spoof, timeouts, UTF-8 byte-safe truncation, MCP Elicitation, and `lockout_health`. |
| `src/proxy/upstream.ts` | `StdioUpstreamBridge` (`SIGTERM`->`SIGKILL` escalation) and `StreamableHttpUpstreamBridge` (HTTPS enforcement, SSE parsing, `Mcp-Protocol-Version`, `AbortController` timeouts, 5 MB body cap). |
| `src/policy/schema.ts` | Zod schema & YAML loader for `mcp-lockout.yaml` plus `MCP_LOCKOUT_READONLY` deployment override. |
| `src/policy/evaluator.ts` | Fail-closed tool classification (mutating keywords beat untrusted `readOnlyHint`), glob allow/deny lists, and blast-radius array caps. |
| `src/policy/plan-gate.ts` | Fail-closed `.mcp-lockout/plans.json` with SHA-256 canonical hashing, 6-char min prefix, TTL, `pruneExpired()`, single-use consumption, and tamper detection. |
| `src/simulators/preflight.ts` | `fs-diff` (aliases, `file://`, 2 MB/binary guard), hardened `sql-preview` (dollar-quoting, `maxRisk`, `RETURNING` strip), native `schema-dryrun`, and `plan-preview`. |
| `src/simulators/sqlite-live.ts` | Node 22 built-in `node:sqlite` `BEGIN IMMEDIATE ... ROLLBACK` simulator with forbidden-keyword guard (`load_extension`/`ATTACH`/`PRAGMA`/`VACUUM`). |
| `src/security/pinning.ts` | Fail-closed SHA-256 schema pinning (`tools.lock.json`) + invisible/bidi Unicode and EN/ES tool-poisoning scanner. |
| `src/security/paths.ts` | Symlink-safe workspace root containment, `file://` URI decoding, and sensitive OS/credential path blocking. |
| `src/security/redactor.ts` | Secret parameter rejection and deep token/JWT/cloud-key/DB-URL-password redaction for responses and audit entries. |
| `src/audit/hmac-log.ts` | Fail-closed HMAC-SHA256 chained JSONL audit log with `O(1)` tail reader, `timingSafeEqual` verify, and `keySource` tracking. |
| `src/audit/html-report.ts` | Responsive offline HTML governance dossier with Pinned Tool Schemas table, key-source badge, ARIA tabs, and `@media print`. |
| `src/agents/sync.ts` | Multi-agent discovery (local + remote, incl. Windsurf), atomic writes, backup creation, invalid-JSON reporting, header warnings, and clean unwrap. |
| `src/utils/file-lock.ts` | Advisory `O_CREAT|O_EXCL` lock with unique ownership tokens, stale-lock recovery, and `fsyncSync` atomic temp+rename writes. |
| `src/cli.ts`, `src/cli/watch.ts`, `src/cli/demo.ts` | CLI including `mcp-lockout doctor`, interactive `watch` TUI with toast feedback, and 1-command `demo`. |
