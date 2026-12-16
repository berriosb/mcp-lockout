# Architecture

`mcp-lockout` is a lightweight, zero-bloat (`zod` + `yaml` only) Lockout/Tagout (LOTO) proxy that sits transparently between **any MCP client** (Claude Code, OpenCode, Cursor, Antigravity, Codex) and **any `stdio` MCP server**.

## Request & Lockout Lifecycle

```mermaid
flowchart TD
    C["MCP Client (Claude Code / OpenCode / Cursor / Codex / Antigravity)"]
    P["StdioLockoutProxy (JSON-RPC 2.0)"]
    PIN["SchemaPinStore (tools.lock.json + Poisoning Scanner)"]
    SEC["Boundary Guards (Path Containment + Secret Arg Blocker)"]
    POL["Policy Evaluator (allow/deny, annotations, --readonly, blastRadius)"]
    GATE["2-Phase PlanStore (SHA-256 plan_hash, single-use, TTL)"]
    SIM["3-Level Preflight Engine (fs-diff -> sql-preview -> schema-dryrun -> plan-preview)"]
    AUD["HmacAuditLog (Fail-Closed HMAC-SHA256 Chain + File Lock)"]
    UP["Upstream MCP Server (stdio subprocess)"]
    OP["Human Operator (mcp-lockout watch / approve)"]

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
| `src/proxy/stdio-proxy.ts` | Transparent JSON-RPC 2.0 `stdio` proxy, lazy catalog loader, response redaction/truncation, and injected `lockout_health` tool. |
| `src/policy/schema.ts` | Zod schema & YAML loader for `mcp-lockout.yaml` plus `MCP_LOCKOUT_READONLY` deployment override. |
| `src/policy/evaluator.ts` | Fail-closed tool classification (`read` / `mutate` / `blocked`), glob allow/deny lists, and blast-radius array caps. |
| `src/policy/plan-gate.ts` | Persistent `.mcp-lockout/plans.json` with SHA-256 canonical payload hashing, TTL, single-use consumption, and tamper detection. |
| `src/simulators/preflight.ts` | 3-level preflight simulation (`fs-diff`, hardened `sql-preview`, native `schema-dryrun`, universal `plan-preview`). |
| `src/security/pinning.ts` | SHA-256 tool schema pinning (`tools.lock.json`) against rug-pulls + description prompt-injection scanner. |
| `src/security/paths.ts` | Symlink-safe workspace root containment, `file://` URI decoding, and sensitive OS/credential path blocking. |
| `src/security/redactor.ts` | Secret parameter rejection and deep token/private-key redaction for responses and audit entries. |
| `src/audit/hmac-log.ts` | Fail-closed HMAC-SHA256 chained JSONL audit log with actor & client attribution and cryptographic `verifyAuditLog`. |
| `src/audit/html-report.ts` | Self-contained offline HTML governance & audit dossier (`mcp-lockout audit report`). |
| `src/agents/sync.ts` | Multi-agent config discovery, dry-run-by-default wrapping, idempotent sync, backup creation, and clean unwrap. |
| `src/utils/file-lock.ts` | Zero-dependency advisory `O_CREAT|O_EXCL` file lock with stale-lock recovery and atomic temp+rename writes. |
| `src/cli/watch.ts` & `src/cli/demo.ts` | Real-time single-keypress operator approval console (`watch`) and 1-command self-contained showcase (`demo`). |
